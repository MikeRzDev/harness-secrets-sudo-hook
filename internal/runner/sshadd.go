package runner

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/MikeRzDev/harness-secrets-sudo-hook/internal/cache"
	"github.com/MikeRzDev/harness-secrets-sudo-hook/internal/prompt"
)

// MaxKeyLifetime bounds how long psudo --ssh-add keeps a key in ssh-agent.
const MaxKeyLifetime = 24 * time.Hour

// KeyAdder is psudo --ssh-add: it loads an SSH key into the user's ssh-agent
// for a limited time, asking for a locked key's passphrase in a dialog.
// Plain ssh, scp, rsync and git then use the key from the agent, with no
// prompt, until the time is up.
type KeyAdder struct {
	Title  string
	SSHAdd string // ssh-add
	KeyGen string // ssh-keygen, which checks the passphrase first
	// Env is the caller's environment. Only SSH_AUTH_SOCK (checked by
	// checkAgent), LANG and LC_* are taken from it (see keyToolEnv).
	Env    []string
	Ask    prompt.Asker
	Stdout io.Writer
	Stderr io.Writer
}

func (k *KeyAdder) fail(format string, args ...any) {
	fmt.Fprintf(k.Stderr, "psudo: "+format+"\n", args...)
}

// Add loads the key at path into ssh-agent for lifetime and returns psudo's
// exit code: 0, ExitCancelled, ExitAuthFailed (WRONG PASSPHRASE),
// ExitNoProvider (no dialog), ExitUsage or 1.
func (k *KeyAdder) Add(ctx context.Context, path string, lifetime time.Duration) int {
	if lifetime < time.Second || lifetime > MaxKeyLifetime {
		k.fail("the key's time in ssh-agent must be between 1 second and %d hours", int(MaxKeyLifetime/time.Hour))
		return ExitUsage
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		k.fail("cannot find the SSH key %s", path)
		return ExitUsage
	}
	if info, err := os.Stat(abs); err != nil || !info.Mode().IsRegular() {
		k.fail("%s is not an SSH private key file", KeyLabel(abs))
		return ExitUsage
	}
	if k.SSHAdd == "" || k.KeyGen == "" {
		k.fail("ssh-add and ssh-keygen are needed to load a key into ssh-agent")
		return 1
	}
	ag, err := checkAgent(envValue(k.Env, "SSH_AUTH_SOCK"))
	if err != nil {
		k.fail("%s. The key was not loaded.", err)
		return 1
	}
	label := KeyLabel(abs)
	var pass []byte
	if encryptedKey(abs) {
		minutes := (lifetime + time.Minute - 1) / time.Minute
		text := "Key: " + label + "\nOn: this computer\n" + prompt.UserLine(cache.Account()) +
			"\nAgent: " + ag.exe + " (pid " + fmt.Sprint(ag.pid) + ")\n\nThe SSH key " + label + " is locked. Its passphrase unlocks it and loads it into ssh-agent for " +
			fmt.Sprintf("%d minute(s)", minutes) + ". Until then, any program running as you (ssh, scp, rsync, git) " +
			"can use the key without asking."
		pass, err = k.Ask(ctx, prompt.Request{Title: k.Title, Text: text, Timeout: prompt.DefaultTimeout})
		switch {
		case errors.Is(err, prompt.ErrNoProvider):
			k.fail("no password dialog is available (a logged-in desktop session is required)")
			return ExitNoProvider
		case err != nil:
			k.fail("the passphrase dialog was cancelled or timed out; the key was not loaded")
			return ExitCancelled
		}
		defer prompt.Zero(pass)
		if !keyUnlocks(ctx, k.KeyGen, k.Env, abs, pass) {
			k.fail("WRONG PASSPHRASE: that passphrase does not unlock the SSH key %s. The key was not loaded.", label)
			return ExitAuthFailed
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	// ssh-add reads the passphrase from stdin: it has no terminal (a session
	// of its own) and may not ask any other way. -t is always set, so the key
	// never stays in the agent for good.
	// The agent is checked again just before: its socket must still be the
	// one verified above.
	if !ag.unchanged() {
		k.fail("SSH_AUTH_SOCK (%s) changed after psudo checked it. The key was not loaded.", ag.socket)
		return 1
	}
	cmd := exec.CommandContext(ctx, k.SSHAdd, "-t", fmt.Sprint(int(lifetime/time.Second)), "--", abs)
	cmd.Env = keyToolEnv(k.Env, ag.socket)
	cmd.Stdin = bytes.NewReader(nil)
	if pass != nil {
		in := append(append([]byte{}, pass...), '\n')
		defer prompt.Zero(in)
		cmd.Stdin = bytes.NewReader(in)
	}
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Run(); err != nil {
		for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
			if line != "" && !strings.HasPrefix(line, "Enter passphrase") {
				fmt.Fprintln(k.Stderr, line)
			}
		}
		k.fail("ssh-add could not load the SSH key %s into ssh-agent (its reason is above)", label)
		return 1
	}
	if !ag.unchanged() {
		k.fail("WARNING: SSH_AUTH_SOCK (%s) changed while the key was being loaded, so the key may have gone to "+
			"another program. Remove it there (ssh-add -d %s) and check what replaced that socket.", ag.socket, abs)
		return 1
	}
	fmt.Fprintf(k.Stdout, "psudo: loaded the SSH key %s into ssh-agent for %s; ssh, scp, rsync and git use it until then "+
		"(ssh-add -d %s removes it sooner)\n", label, lifetime, abs)
	return 0
}

// keyUnlocks reports whether pass unlocks the key at path: ssh-keygen -y
// reads it from stdin (it has no terminal, and may not ask any other way)
// and prints only the public key.
func keyUnlocks(ctx context.Context, keygen string, environ []string, path string, pass []byte) bool {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, keygen, "-y", "-f", path)
	cmd.Env = keyToolEnv(environ, "")
	in := append(append([]byte{}, pass...), '\n')
	defer prompt.Zero(in)
	cmd.Stdin = bytes.NewReader(in)
	cmd.Stdout, cmd.Stderr = io.Discard, io.Discard
	// A session of its own has no terminal, so ssh-keygen reads stdin.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	return cmd.Run() == nil
}

func envValue(env []string, name string) string {
	for _, kv := range env {
		if k, v, ok := strings.Cut(kv, "="); ok && k == name {
			return v
		}
	}
	return ""
}
