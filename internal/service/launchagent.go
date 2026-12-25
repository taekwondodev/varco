package service

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

const LaunchAgentLabel = "com.taekwondodev.varco"

type LaunchAgentConfig struct {
	Label           string
	BinaryPath      string
	DataAddr        string
	TailscaleAllow  []string
	TailscaleSocket string
	StateDir        string
	ConfigDir       string
	LogPath         string
}

func DefaultPlistPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home directory: %w", err)
	}
	return filepath.Join(home, "Library", "LaunchAgents", LaunchAgentLabel+".plist"), nil
}

func RenderPlist(cfg LaunchAgentConfig) ([]byte, error) {
	if strings.TrimSpace(cfg.BinaryPath) == "" {
		return nil, errors.New("binary path is required")
	}
	label := cfg.Label
	if label == "" {
		label = LaunchAgentLabel
	}

	args := []string{cfg.BinaryPath, "up"}
	if cfg.DataAddr != "" {
		args = append(args, "--addr", cfg.DataAddr)
	}
	if len(cfg.TailscaleAllow) > 0 {
		args = append(args, "--tailscale-allow", strings.Join(cfg.TailscaleAllow, ","))
	}
	if cfg.TailscaleSocket != "" {
		args = append(args, "--tailscale-sock", cfg.TailscaleSocket)
	}

	var b bytes.Buffer
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n")
	b.WriteString(`<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">` + "\n")
	b.WriteString(`<plist version="1.0">` + "\n")
	b.WriteString(`<dict>` + "\n")
	writeKV(&b, "Label", label)
	b.WriteString("\t<key>ProgramArguments</key>\n\t<array>\n")
	for _, arg := range args {
		b.WriteString("\t\t<string>")
		_ = xml.EscapeText(&b, []byte(arg))
		b.WriteString("</string>\n")
	}
	b.WriteString("\t</array>\n")

	if cfg.StateDir != "" || cfg.ConfigDir != "" {
		b.WriteString("\t<key>EnvironmentVariables</key>\n\t<dict>\n")
		if cfg.StateDir != "" {
			writeNestedKV(&b, "VARCO_STATE_DIR", cfg.StateDir)
		}
		if cfg.ConfigDir != "" {
			writeNestedKV(&b, "VARCO_CONFIG_DIR", cfg.ConfigDir)
		}
		b.WriteString("\t</dict>\n")
	}

	b.WriteString("\t<key>RunAtLoad</key>\n\t<true/>\n")
	b.WriteString("\t<key>KeepAlive</key>\n\t<true/>\n")
	if cfg.LogPath != "" {
		writeKV(&b, "StandardOutPath", cfg.LogPath)
		writeKV(&b, "StandardErrorPath", cfg.LogPath)
	}
	b.WriteString("</dict>\n</plist>\n")
	return b.Bytes(), nil
}

func writeKV(b *bytes.Buffer, key, val string) {
	b.WriteString("\t<key>")
	_ = xml.EscapeText(b, []byte(key))
	b.WriteString("</key>\n\t<string>")
	_ = xml.EscapeText(b, []byte(val))
	b.WriteString("</string>\n")
}

func writeNestedKV(b *bytes.Buffer, key, val string) {
	b.WriteString("\t\t<key>")
	_ = xml.EscapeText(b, []byte(key))
	b.WriteString("</key>\n\t\t<string>")
	_ = xml.EscapeText(b, []byte(val))
	b.WriteString("</string>\n")
}

func WritePlist(plistPath string, cfg LaunchAgentConfig) error {
	data, err := RenderPlist(cfg)
	if err != nil {
		return err
	}
	dir := filepath.Dir(plistPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create launch agents dir: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".varco-plist-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	renamed := false
	defer func() {
		if !renamed {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, plistPath); err != nil {
		return err
	}
	renamed = true
	return nil
}

func RemovePlist(plistPath string) error {
	err := os.Remove(plistPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func LaunchctlBootstrap(plistPath string) error {
	domain := "gui/" + strconv.Itoa(os.Getuid())
	_ = exec.Command("launchctl", "bootout", domain, plistPath).Run()
	out, err := exec.Command("launchctl", "bootstrap", domain, plistPath).CombinedOutput()
	if err != nil {
		return fmt.Errorf("launchctl bootstrap failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func LaunchctlBootout(plistPath string) error {
	domain := "gui/" + strconv.Itoa(os.Getuid())
	out, err := exec.Command("launchctl", "bootout", domain, plistPath).CombinedOutput()
	if err != nil && !strings.Contains(string(out), "No such process") && !strings.Contains(string(out), "Could not find") {
		return fmt.Errorf("launchctl bootout failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}
