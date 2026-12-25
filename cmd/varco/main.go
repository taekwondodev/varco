package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/taekwondodev/varco/internal/daemon"
	"github.com/taekwondodev/varco/internal/policy"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		printUsage()
		return 0
	}

	switch args[0] {
	case "up":
		return cmdUp(args[1:])
	case "status":
		return cmdStatus()
	case "init":
		return cmdInit()
	case "add":
		return cmdAdd(args[1:])
	case "secrets":
		return cmdSecrets()
	case "rm":
		return cmdRm(args[1:])
	case "use":
		return cmdUse(args[1:])
	case "ls":
		return cmdLs()
	case "stop":
		return cmdStop(args[1:])
	case "log":
		return cmdLog(args[1:])
	default:
		return cmdExec(args)
	}
}

func printUsage() {
	fmt.Print(`varco - local credential broker for developer and agent sessions

Usage:
  varco <cmd> [args...]                Run command with default or directory policy
  varco -p <policy> <cmd> [args...]    Run command with explicit policy
  varco -- <cmd> [args...]             Run command whose name matches a varco subcommand

Daemon & sessions:
  varco up [--addr 127.0.0.1:7420]     Start the local daemon
  varco status                         Show daemon status
  varco ls                             List active sessions
  varco stop [<id> | --all]            Revoke one or all sessions
  varco log [-n 50]                    Show recent audit events

Secrets & policies:
  varco init                           Create a starter default policy file
  varco add <name> [--stdin]           Store a static secret in the encrypted vault
  varco secrets                        List stored secret names
  varco rm <name>                      Delete a stored secret
  varco use <policy>                   Save default policy for the current directory
`)
}

func clientAndPaths() (*daemon.Client, string, string, error) {
	stateDir, configDir, err := daemon.DefaultPaths()
	if err != nil {
		return nil, "", "", err
	}
	sock := filepath.Join(stateDir, "admin.sock")
	return daemon.NewClient(sock), stateDir, configDir, nil
}

func cmdUp(args []string) int {
	fs := flag.NewFlagSet("up", flag.ContinueOnError)
	addr := fs.String("addr", "", "data-plane listen address (default 127.0.0.1:7420)")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	d, err := daemon.Start(daemon.Config{DataAddr: *addr})
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}

	fmt.Printf("varco up\n  data:  %s\n  admin: %s\n", d.DataURL(), d.AdminSocket())

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := d.Shutdown(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "shutdown error: %v\n", err)
		return 1
	}
	return 0
}

func cmdStatus() int {
	c, _, _, err := clientAndPaths()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	st, err := c.Status(context.Background())
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	fmt.Printf("pid:      %d\n", st.PID)
	fmt.Printf("data:     %s\n", st.DataURL)
	fmt.Printf("admin:    %s\n", st.AdminSocket)
	fmt.Printf("host_id:  %s\n", st.HostID)
	fmt.Printf("sessions: %d\n", st.ActiveSessions)
	fmt.Printf("secrets:  %d\n", st.SecretsCount)
	if len(st.Policies) > 0 {
		fmt.Printf("policies: %s\n", strings.Join(st.Policies, ", "))
	}
	return 0
}

func cmdInit() int {
	_, configDir, err := daemon.DefaultPaths()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	polDir := filepath.Join(configDir, "policies")
	if err := os.MkdirAll(polDir, 0o700); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	target := filepath.Join(polDir, "default.json")
	if _, err := os.Stat(target); err == nil {
		fmt.Printf("policy already exists: %s\n", target)
		return 0
	}
	starter := `{
  "name": "default",
  "default_ttl": "4h",
  "rate_limit_rpm": 120,
  "env": {
    "OPENAI_API_KEY": "$VARCO_TOKEN",
    "OPENAI_BASE_URL": "$VARCO_URL/llm/openai"
  },
  "routes": {
    "llm/openai": {
      "target": "https://api.openai.com/v1",
      "secret": "openai-api",
      "auth_header": "Authorization",
      "auth_prefix": "Bearer ",
      "methods": ["GET", "POST"],
      "path_prefixes": ["/"]
    }
  }
}
`
	if err := os.WriteFile(target, []byte(starter), 0o600); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	fmt.Printf("created starter policy: %s\n", target)
	return 0
}

func cmdAdd(args []string) int {
	fs := flag.NewFlagSet("add", flag.ContinueOnError)
	fromStdin := fs.Bool("stdin", false, "read secret value from stdin")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: varco add <name> [--stdin]")
		return 2
	}
	name := fs.Arg(0)

	var val string
	if *fromStdin || !isTerminal(os.Stdin) {
		raw, err := io.ReadAll(io.LimitReader(os.Stdin, 1<<20))
		if err != nil {
			fmt.Fprintf(os.Stderr, "error reading stdin: %v\n", err)
			return 1
		}
		val = strings.TrimRight(string(raw), "\r\n")
	} else {
		var err error
		val, err = promptSecret(fmt.Sprintf("Secret value for %q: ", name))
		if err != nil {
			fmt.Fprintf(os.Stderr, "error reading secret: %v\n", err)
			return 1
		}
	}
	if val == "" {
		fmt.Fprintln(os.Stderr, "error: secret value cannot be empty")
		return 1
	}

	c, _, _, err := clientAndPaths()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	if err := c.SetSecret(context.Background(), name, val); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	fmt.Printf("stored secret %q\n", name)
	return 0
}

func cmdSecrets() int {
	c, _, _, err := clientAndPaths()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	items, err := c.ListSecrets(context.Background())
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	if len(items) == 0 {
		fmt.Println("no stored secrets")
		return 0
	}
	for _, item := range items {
		fmt.Printf("%-24s %-10s updated %s\n", item.Name, item.Kind, item.UpdatedAt.Local().Format(time.RFC3339))
	}
	return 0
}

func cmdRm(args []string) int {
	if len(args) != 1 {
		fmt.Fprintln(os.Stderr, "usage: varco rm <name>")
		return 2
	}
	c, _, _, err := clientAndPaths()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	if err := c.DeleteSecret(context.Background(), args[0]); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	fmt.Printf("deleted secret %q\n", args[0])
	return 0
}

func cmdUse(args []string) int {
	if len(args) != 1 {
		fmt.Fprintln(os.Stderr, "usage: varco use <policy>")
		return 2
	}
	stateDir, configDir, err := daemon.DefaultPaths()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	loader := &policy.Loader{
		PoliciesDir: filepath.Join(configDir, "policies"),
		DirMapPath:  filepath.Join(stateDir, "dir-policies.json"),
	}
	if _, err := loader.Load(args[0]); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	cwd, err := os.Getwd()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	if err := loader.SaveDirPolicy(cwd, args[0]); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	fmt.Printf("saved policy %q for %s\n", args[0], cwd)
	return 0
}

func cmdLs() int {
	c, _, _, err := clientAndPaths()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	list, err := c.ListSessions(context.Background())
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	if len(list) == 0 {
		fmt.Println("no active sessions")
		return 0
	}
	now := time.Now()
	for _, s := range list {
		rem := s.ExpiresAt.Sub(now).Round(time.Second)
		if rem < 0 {
			rem = 0
		}
		fmt.Printf("%-10s %-16s expires in %-10s %s\n", s.ID, s.Policy, rem, s.Label)
	}
	return 0
}

func cmdStop(args []string) int {
	c, _, _, err := clientAndPaths()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	if len(args) == 1 && args[0] == "--all" {
		n, err := c.RevokeAll(context.Background())
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		fmt.Printf("revoked %d session(s)\n", n)
		return 0
	}
	if len(args) != 1 {
		fmt.Fprintln(os.Stderr, "usage: varco stop <id> | varco stop --all")
		return 2
	}
	if err := c.RevokeSession(context.Background(), args[0]); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	fmt.Printf("revoked session %s\n", args[0])
	return 0
}

func cmdLog(args []string) int {
	limit := 50
	for i := 0; i < len(args); i++ {
		if args[i] == "-n" && i+1 < len(args) {
			n, err := strconv.Atoi(args[i+1])
			if err != nil || n <= 0 {
				fmt.Fprintln(os.Stderr, "usage: varco log [-n 50]")
				return 2
			}
			limit = n
			i++
		}
	}
	c, _, _, err := clientAndPaths()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	events, err := c.AuditTail(context.Background(), limit)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	if len(events) == 0 {
		fmt.Println("no audit events")
		return 0
	}
	for _, ev := range events {
		extra := fmt.Sprintf("%d %dms", ev.Status, ev.LatencyMS)
		if ev.Reason != "" {
			extra = ev.Reason + " " + extra
		}
		fmt.Printf("%s %-5s %-8s %s/%s %-6s %s (%s)\n",
			ev.Timestamp.Local().Format("15:04:05"),
			ev.Decision,
			ev.SessionID,
			ev.Adapter,
			ev.Route,
			ev.Method,
			ev.Target,
			extra,
		)
	}
	return 0
}

func cmdExec(args []string) int {
	var polName string
	var ttl string

	i := 0
	for i < len(args) {
		switch args[i] {
		case "--":
			i++
			goto doneFlags
		case "-p", "--policy":
			if i+1 >= len(args) {
				fmt.Fprintln(os.Stderr, "error: -p requires a policy name")
				return 2
			}
			polName = args[i+1]
			i += 2
		case "--ttl":
			if i+1 >= len(args) {
				fmt.Fprintln(os.Stderr, "error: --ttl requires a duration")
				return 2
			}
			ttl = args[i+1]
			i += 2
		default:
			if strings.HasPrefix(args[i], "-") {
				fmt.Fprintf(os.Stderr, "error: unknown flag %q (use -- before command flags)\n", args[i])
				return 2
			}
			goto doneFlags
		}
	}
doneFlags:
	if i >= len(args) {
		printUsage()
		return 2
	}
	cmdArgs := args[i:]

	c, stateDir, configDir, err := clientAndPaths()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}

	if polName == "" {
		loader := &policy.Loader{
			PoliciesDir: filepath.Join(configDir, "policies"),
			DirMapPath:  filepath.Join(stateDir, "dir-policies.json"),
		}
		cwd, err := os.Getwd()
		if err == nil {
			resolved, rerr := loader.ResolveDirPolicy(cwd)
			if rerr == nil && resolved != "" {
				polName = resolved
			}
		}
		if polName == "" {
			polName = "default"
		}
	}

	created, err := c.CreateSession(context.Background(), polName, ttl, cmdArgs[0])
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}

	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = c.RevokeSession(ctx, created.Info.ID)
	}()

	child := exec.Command(cmdArgs[0], cmdArgs[1:]...)
	child.Stdin = os.Stdin
	child.Stdout = os.Stdout
	child.Stderr = os.Stderr
	child.Env = mergeEnv(os.Environ(), created.Env)

	if err := child.Start(); err != nil {
		fmt.Fprintf(os.Stderr, "error starting %q: %v\n", cmdArgs[0], err)
		return 127
	}

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	doneCh := make(chan struct{})
	go func() {
		for {
			select {
			case sig := <-sigCh:
				if child.Process != nil {
					_ = child.Process.Signal(sig)
				}
			case <-doneCh:
				return
			}
		}
	}()

	waitErr := child.Wait()
	close(doneCh)
	signal.Stop(sigCh)

	if waitErr == nil {
		return 0
	}
	var exitErr *exec.ExitError
	if errors.As(waitErr, &exitErr) {
		return exitErr.ExitCode()
	}
	fmt.Fprintf(os.Stderr, "error waiting for %q: %v\n", cmdArgs[0], waitErr)
	return 1
}

func mergeEnv(base []string, overrides map[string]string) []string {
	out := make([]string, 0, len(base)+len(overrides))
	for _, entry := range base {
		k, _, ok := strings.Cut(entry, "=")
		if ok {
			if _, replaced := overrides[k]; replaced {
				continue
			}
		}
		out = append(out, entry)
	}
	for k, v := range overrides {
		out = append(out, k+"="+v)
	}
	return out
}

func isTerminal(f *os.File) bool {
	info, err := f.Stat()
	if err != nil {
		return false
	}
	return (info.Mode() & os.ModeCharDevice) != 0
}

func promptSecret(prompt string) (string, error) {
	fmt.Fprint(os.Stderr, prompt)
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return "", err
	}
	defer tty.Close()

	sttyOff := exec.Command("stty", "-echo")
	sttyOff.Stdin = tty
	_ = sttyOff.Run()
	defer func() {
		sttyOn := exec.Command("stty", "echo")
		sttyOn.Stdin = tty
		_ = sttyOn.Run()
		fmt.Fprintln(os.Stderr)
	}()

	var buf []byte
	b := make([]byte, 1)
	for {
		n, err := tty.Read(b)
		if n > 0 {
			if b[0] == '\n' || b[0] == '\r' {
				break
			}
			buf = append(buf, b[0])
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return "", err
		}
	}
	return string(buf), nil
}
