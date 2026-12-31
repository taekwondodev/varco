package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/taekwondodev/varco/internal/audit"
	"github.com/taekwondodev/varco/internal/daemon"
	"github.com/taekwondodev/varco/internal/oauth"
	"github.com/taekwondodev/varco/internal/policy"
	"github.com/taekwondodev/varco/internal/service"
	"github.com/taekwondodev/varco/internal/vault"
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
	case "down":
		return cmdDown()
	case "status":
		return cmdStatus()
	case "check":
		return cmdCheck()
	case "service":
		return cmdService(args[1:])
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
	case "git-credential":
		return cmdGitCredential(args[1:])
	default:
		return cmdExec(args)
	}
}

func printUsage() {
	fmt.Print(`varco - credential broker, secret-injecting proxy, and allowlisted egress proxy for macOS

Usage:
  varco <cmd> [args...]                  Run command with default or directory policy
  varco -p <policy> <cmd> [args...]      Run command with explicit policy
  varco -d [-p <policy>] [--ttl 8h]      Create a detached persistent session (prints env)
  varco -- <cmd> [args...]               Run command whose name matches a varco subcommand

Daemon & sessions:
  varco up [--addr 127.0.0.1:7420] [--tailscale-allow a,b]
  varco down                             Gracefully stop the running daemon
  varco status                           Show daemon status
  varco check                            Validate all policies against stored vault credentials
  varco service install|uninstall        Manage the macOS LaunchAgent plist
  varco ls                               List active sessions
  varco stop [<id> | --all]              Revoke one or all sessions
  varco log [-n 50]                      Show recent audit events

Secrets & policies:
  varco init                             Create a starter default policy file
  varco add openai [--name openai] [--new-client]  Sign in with ChatGPT (OpenAI OAuth)
  varco add <name> [--stdin]             Store a static secret
  varco add <name> --ssh <keyfile>       Store an SSH private key
  varco add <name> --github-app --app-id ID --installation-id ID --pem FILE
  varco add <name> --aws-role --role-arn ARN --region REGION
  varco secrets                          List stored credential names
  varco rm <name>                        Delete a stored credential
  varco use <policy>                     Save default policy for the current directory

Helpers:
  varco git-credential <get|store|erase> Git credential helper backed by VARCO_URL/VARCO_TOKEN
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
	tsAllow := fs.String("tailscale-allow", "", "comma-separated Tailscale logins or tags allowed on non-loopback")
	tsSock := fs.String("tailscale-sock", "", "path to tailscaled Unix socket")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	var allowList []string
	if strings.TrimSpace(*tsAllow) != "" {
		for _, item := range strings.Split(*tsAllow, ",") {
			if t := strings.TrimSpace(item); t != "" {
				allowList = append(allowList, t)
			}
		}
	}

	d, err := daemon.Start(daemon.Config{
		DataAddr:        *addr,
		TailscaleAllow:  allowList,
		TailscaleSocket: *tsSock,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}

	fmt.Printf("varco up\n  data:  %s\n  admin: %s\n", d.DataURL(), d.AdminSocket())
	if len(allowList) > 0 {
		fmt.Printf("  ts:    %s\n", strings.Join(allowList, ", "))
	}

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	select {
	case <-sigCh:
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := d.Shutdown(ctx); err != nil {
			fmt.Fprintf(os.Stderr, "shutdown error: %v\n", err)
			return 1
		}
	case <-d.Done():
	}
	return 0
}

func cmdDown() int {
	c, _, _, err := clientAndPaths()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	if err := c.Shutdown(context.Background()); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	fmt.Println("varco daemon stopped")
	return 0
}

func cmdCheck() int {
	c, _, _, err := clientAndPaths()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	report, err := c.Check(context.Background())
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	if report.OK {
		fmt.Printf("ok: %d policy file(s) validated against vault\n", report.PoliciesChecked)
		return 0
	}
	for _, iss := range report.Issues {
		if iss.Field != "" {
			fmt.Fprintf(os.Stderr, "error [%s %s]: %s\n", iss.Policy, iss.Field, iss.Message)
		} else {
			fmt.Fprintf(os.Stderr, "error [%s]: %s\n", iss.Policy, iss.Message)
		}
	}
	return 1
}

func cmdService(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: varco service install [--addr ...] [--tailscale-allow ...] [--no-load] | varco service uninstall")
		return 2
	}
	plistPath, err := service.DefaultPlistPath()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}

	switch args[0] {
	case "install":
		fs := flag.NewFlagSet("service install", flag.ContinueOnError)
		addr := fs.String("addr", "", "data-plane listen address")
		tsAllow := fs.String("tailscale-allow", "", "comma-separated Tailscale logins or tags")
		tsSock := fs.String("tailscale-sock", "", "path to tailscaled Unix socket")
		noLoad := fs.Bool("no-load", false, "write plist without calling launchctl bootstrap")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		binPath, err := os.Executable()
		if err != nil {
			fmt.Fprintf(os.Stderr, "error resolving binary path: %v\n", err)
			return 1
		}
		if resolved, rerr := filepath.EvalSymlinks(binPath); rerr == nil {
			binPath = resolved
		}
		stateDir, configDir, err := daemon.DefaultPaths()
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		var allowList []string
		if strings.TrimSpace(*tsAllow) != "" {
			for _, item := range strings.Split(*tsAllow, ",") {
				if t := strings.TrimSpace(item); t != "" {
					allowList = append(allowList, t)
				}
			}
		}
		cfg := service.LaunchAgentConfig{
			BinaryPath:      binPath,
			DataAddr:        *addr,
			TailscaleAllow:  allowList,
			TailscaleSocket: *tsSock,
			StateDir:        stateDir,
			ConfigDir:       configDir,
			LogPath:         filepath.Join(stateDir, "daemon.log"),
		}
		if err := service.WritePlist(plistPath, cfg); err != nil {
			fmt.Fprintf(os.Stderr, "error writing plist: %v\n", err)
			return 1
		}
		if !*noLoad {
			if err := service.LaunchctlBootstrap(plistPath); err != nil {
				fmt.Fprintf(os.Stderr, "wrote %s, but %v\n", plistPath, err)
				return 1
			}
		}
		fmt.Printf("installed LaunchAgent: %s\n", plistPath)
		return 0

	case "uninstall":
		_ = service.LaunchctlBootout(plistPath)
		if err := service.RemovePlist(plistPath); err != nil {
			fmt.Fprintf(os.Stderr, "error removing plist: %v\n", err)
			return 1
		}
		fmt.Printf("uninstalled LaunchAgent: %s\n", plistPath)
		return 0

	default:
		fmt.Fprintln(os.Stderr, "usage: varco service install | varco service uninstall")
		return 2
	}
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
	if len(st.TailscaleAllow) > 0 {
		fmt.Printf("ts_allow: %s\n", strings.Join(st.TailscaleAllow, ", "))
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
      "secret": "openai",
      "auth_header": "Authorization",
      "auth_prefix": "Bearer ",
      "methods": ["GET", "POST"],
      "path_prefixes": ["/responses", "/models"]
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
	if len(args) > 0 && args[0] == "openai" {
		return cmdAddOpenAI(args[1:])
	}

	fs := flag.NewFlagSet("add", flag.ContinueOnError)
	fromStdin := fs.Bool("stdin", false, "read secret value from stdin")
	sshPath := fs.String("ssh", "", "path to SSH private key file")
	isGHApp := fs.Bool("github-app", false, "store a GitHub App credential")
	appID := fs.String("app-id", "", "GitHub App ID")
	installID := fs.String("installation-id", "", "GitHub App installation ID")
	pemPath := fs.String("pem", "", "path to GitHub App RSA private key PEM")
	ghBaseURL := fs.String("api-base", "", "optional GitHub API base URL override")
	isAWSRole := fs.Bool("aws-role", false, "store an AWS STS role broker credential")
	roleARN := fs.String("role-arn", "", "target AWS IAM Role ARN")
	awsRegion := fs.String("region", "", "AWS region (e.g. eu-south-1)")
	awsEndpoint := fs.String("endpoint", "", "optional custom STS endpoint")

	// Allow flags before or after <name> (e.g. `varco add mykey --ssh ~/.ssh/id_ed25519`).
	var name string
	var flagArgs []string
	for i := 0; i < len(args); i++ {
		if strings.HasPrefix(args[i], "-") {
			flagArgs = append(flagArgs, args[i])
			if i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") &&
				args[i] != "--stdin" && args[i] != "--github-app" && args[i] != "--aws-role" &&
				!strings.Contains(args[i], "=") {
				flagArgs = append(flagArgs, args[i+1])
				i++
			}
		} else if name == "" {
			name = args[i]
		} else {
			flagArgs = append(flagArgs, args[i])
		}
	}
	if err := fs.Parse(flagArgs); err != nil {
		return 2
	}
	if name == "" && fs.NArg() == 1 {
		name = fs.Arg(0)
	}
	if name == "" {
		fmt.Fprintln(os.Stderr, "usage: varco add <name> [--stdin | --ssh FILE | --github-app ... | --aws-role ...]")
		return 2
	}

	c, _, _, err := clientAndPaths()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	ctx := context.Background()

	switch {
	case *sshPath != "":
		raw, err := os.ReadFile(*sshPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error reading ssh key: %v\n", err)
			return 1
		}
		fp, err := c.SetSSHKey(ctx, name, string(raw))
		clear(raw)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		fmt.Printf("stored ssh key %q (%s)\n", name, fp)
		return 0

	case *isGHApp:
		if *appID == "" || *installID == "" || *pemPath == "" {
			fmt.Fprintln(os.Stderr, "error: --github-app requires --app-id, --installation-id, and --pem")
			return 2
		}
		raw, err := os.ReadFile(*pemPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error reading pem: %v\n", err)
			return 1
		}
		err = c.SetGitHubApp(ctx, name, vault.GitHubAppCredential{
			AppID:          *appID,
			InstallationID: *installID,
			PrivateKeyPEM:  vault.NewSecret(string(raw)),
			APIBaseURL:     *ghBaseURL,
		})
		clear(raw)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		fmt.Printf("stored github app %q (app=%s installation=%s)\n", name, *appID, *installID)
		return 0

	case *isAWSRole:
		if *roleARN == "" || *awsRegion == "" {
			fmt.Fprintln(os.Stderr, "error: --aws-role requires --role-arn and --region")
			return 2
		}
		akid, err := promptSecret("AWS Access Key ID: ")
		if err != nil {
			fmt.Fprintf(os.Stderr, "error reading access key: %v\n", err)
			return 1
		}
		sak, err := promptSecret("AWS Secret Access Key: ")
		if err != nil {
			fmt.Fprintf(os.Stderr, "error reading secret key: %v\n", err)
			return 1
		}
		err = c.SetAWSRole(ctx, name, vault.AWSRoleCredential{
			AccessKeyID:     vault.NewSecret(strings.TrimSpace(akid)),
			SecretAccessKey: vault.NewSecret(strings.TrimSpace(sak)),
			RoleARN:         *roleARN,
			Region:          *awsRegion,
			Endpoint:        *awsEndpoint,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		fmt.Printf("stored aws role %q (%s)\n", name, *roleARN)
		return 0

	default:
		var val string
		if *fromStdin || !isTerminal(os.Stdin) {
			raw, err := io.ReadAll(io.LimitReader(os.Stdin, 1<<20))
			if err != nil {
				fmt.Fprintf(os.Stderr, "error reading stdin: %v\n", err)
				return 1
			}
			val = strings.TrimRight(string(raw), "\r\n")
		} else {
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
		if err := c.SetSecret(ctx, name, val); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		fmt.Printf("stored secret %q\n", name)
		return 0
	}
}

func cmdAddOpenAI(args []string) int {
	fs := flag.NewFlagSet("add openai", flag.ContinueOnError)
	name := fs.String("name", "openai", "vault credential name")
	manual := fs.Bool("manual", false, "skip local callback server and paste redirect URL manually")
	newClient := fs.Bool("new-client", false, "ignore saved client_id and register a new dynamic client")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	c, _, _, err := clientAndPaths()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	st, err := c.Status(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}

	existingClientID := ""
	if !*newClient && st.OAuthClients != nil {
		existingClientID = st.OAuthClients[*name]
	}
	flow, err := oauth.StartOpenAIFlow(st.HostID, existingClientID, oauth.DefaultEndpoints())
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}

	fmt.Printf("Open this URL in your browser to sign in with ChatGPT:\n\n  %s\n\n", flow.AuthURL)

	var cb oauth.CallbackResult
	if *manual {
		fmt.Print("Paste the final redirect URL (http://127.0.0.1:1455/auth/callback?...): ")
		line, err := bufio.NewReader(os.Stdin).ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			fmt.Fprintf(os.Stderr, "error reading callback URL: %v\n", err)
			return 1
		}
		cb, err = oauth.ParseCallbackURL(line, flow.Endpoints.RedirectURI, flow.State, flow.ClientID)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
	} else {
		resCh, errCh, cleanup, err := oauth.ListenCallback(ctx, flow)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v (re-run with --manual on headless hosts)\n", err)
			return 1
		}
		defer cleanup()

		fmt.Println("Waiting for browser callback on http://127.0.0.1:1455/auth/callback ...")
		select {
		case cb = <-resCh:
		case cbErr := <-errCh:
			fmt.Fprintf(os.Stderr, "error: %v\n", cbErr)
			return 1
		case <-ctx.Done():
			fmt.Fprintln(os.Stderr, "error: login timed out or cancelled")
			return 1
		}
	}

	cred, err := oauth.ExchangeCode(ctx, nil, flow, cb)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error exchanging code: %v\n", err)
		return 1
	}
	if err := c.SetOAuth(ctx, *name, cred); err != nil {
		fmt.Fprintf(os.Stderr, "error storing oauth credential: %v\n", err)
		return 1
	}
	fmt.Printf("stored OpenAI OAuth credential %q (expires %s)\n", *name, cred.ExpiresAt.Local().Format(time.RFC3339))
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
		summary := ""
		if item.Summary != "" {
			summary = " [" + item.Summary + "]"
		}
		fmt.Printf("%-20s %-11s updated %s%s\n", item.Name, item.Kind, item.UpdatedAt.Local().Format(time.RFC3339), summary)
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
	warning, err := c.DeleteSecret(context.Background(), args[0])
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	if warning != "" {
		fmt.Fprintf(os.Stderr, "warning: %s\n", warning)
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
		fmt.Printf("%s %-5s %-8s %s/%s %-6s %s (%s)\n",
			ev.Timestamp.Local().Format("15:04:05"),
			ev.Decision,
			ev.SessionID,
			ev.Adapter,
			ev.Route,
			ev.Method,
			ev.Target,
			logExtra(ev),
		)
	}
	return 0
}

// logExtra renders the parenthesized tail of a varco log line; transfer
// sizes appear only for events that moved bytes.
func logExtra(ev audit.Event) string {
	extra := fmt.Sprintf("%d %dms", ev.Status, ev.LatencyMS)
	if ev.Reason != "" {
		extra = ev.Reason + " " + extra
	}
	if ev.BytesUp > 0 || ev.BytesDown > 0 {
		extra += " up=" + formatBytes(ev.BytesUp) + " down=" + formatBytes(ev.BytesDown)
	}
	return extra
}

func formatBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return strconv.FormatInt(n, 10) + "B"
	}
	v, suffix := float64(n)/unit, "KB"
	for _, s := range []string{"MB", "GB"} {
		// Promote before rounding would print 1024.0 of the smaller unit.
		if v < unit-0.05 {
			break
		}
		v, suffix = v/unit, s
	}
	return strconv.FormatFloat(v, 'f', 1, 64) + suffix
}

func cmdGitCredential(args []string) int {
	if len(args) == 0 || args[0] != "get" {
		// store/erase are intentional no-ops: varco owns token lifecycle.
		return 0
	}
	attrs := make(map[string]string)
	sc := bufio.NewScanner(os.Stdin)
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			break
		}
		if k, v, ok := strings.Cut(line, "="); ok {
			attrs[k] = v
		}
	}
	if attrs["host"] != "" && attrs["host"] != "github.com" {
		return 0
	}

	baseURL := strings.TrimRight(os.Getenv("VARCO_URL"), "/")
	token := strings.TrimSpace(os.Getenv("VARCO_TOKEN"))
	if baseURL == "" || token == "" {
		fmt.Fprintln(os.Stderr, "varco git-credential: VARCO_URL and VARCO_TOKEN must be set")
		return 1
	}

	req, err := http.NewRequest(http.MethodPost, baseURL+"/github/token", nil)
	if err != nil {
		fmt.Fprintf(os.Stderr, "varco git-credential: %v\n", err)
		return 1
	}
	req.Header.Set("Authorization", "Bearer "+token)

	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		fmt.Fprintf(os.Stderr, "varco git-credential: %v\n", err)
		return 1
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		fmt.Fprintf(os.Stderr, "varco git-credential: broker returned %d: %s\n", resp.StatusCode, strings.TrimSpace(string(body)))
		return 1
	}
	var parsed struct {
		Token string `json:"token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil || parsed.Token == "" {
		fmt.Fprintln(os.Stderr, "varco git-credential: invalid broker response")
		return 1
	}

	fmt.Printf("protocol=https\nhost=github.com\nusername=x-access-token\npassword=%s\n", parsed.Token)
	return 0
}

func cmdExec(args []string) int {
	var polName string
	var ttl string
	var label string
	var detach bool
	var asJSON bool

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
		case "--label":
			if i+1 >= len(args) {
				fmt.Fprintln(os.Stderr, "error: --label requires a value")
				return 2
			}
			label = args[i+1]
			i += 2
		case "-d", "--detach":
			detach = true
			i++
		case "--json":
			asJSON = true
			i++
		default:
			if strings.HasPrefix(args[i], "-") {
				fmt.Fprintf(os.Stderr, "error: unknown flag %q (use -- before command flags)\n", args[i])
				return 2
			}
			goto doneFlags
		}
	}
doneFlags:
	if !detach && i >= len(args) {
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

	if label == "" {
		if len(cmdArgs) > 0 {
			label = cmdArgs[0]
		} else {
			label = "detached"
		}
	}

	created, err := c.CreateSession(context.Background(), polName, ttl, label)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}

	if detach {
		if asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(created)
			return 0
		}
		fmt.Printf("# session %s (policy=%s, expires=%s)\n", created.Info.ID, created.Info.Policy, created.Info.ExpiresAt.Local().Format(time.RFC3339))
		keys := make([]string, 0, len(created.Env))
		for k := range created.Env {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Printf("export %s=%q\n", k, created.Env[k])
		}
		return 0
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
