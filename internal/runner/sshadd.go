package runner

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/MikeRzDev/harness-secrets-sudo-hook/internal/cache"
	"github.com/MikeRzDev/harness-secrets-sudo-hook/internal/prompt"
)

// MaxKeyLifetime bounds how long psudo --ssh-add keeps a key in ssh-agent.
const MaxKeyLifetime = 24 * time.Hour

// maxKeyFile bounds the key file psudo reads.
const maxKeyFile = 1 << 20

// KeyAdder is psudo --ssh-add: it loads an SSH key into the login session's
// ssh-agent for a limited time, asking for a locked key's passphrase in a
// dialog. Plain ssh, scp, rsync and git then use the key from the agent,
// with no prompt, until the time is up.
//
// psudo reads the key file once, decrypts it itself, and adds it over the
// one connection it verified to end at the session's agent (see
// connectSessionAgent). No other program gets the passphrase or the key.
type KeyAdder struct {
	Title string
	// Launchctl is launchd's tool (Launchctl on macOS). "" means psudo
	// cannot verify a session agent here, and refuses.
	Launchctl string
	UID       int
	// Env is the caller's environment. Only SSH_AUTH_SOCK is read from it,
	// to warn when it is not the session's agent.
	Env    []string
	Ask    prompt.Asker
	Stdout io.Writer
	Stderr io.Writer
}

func (k *KeyAdder) fail(format string, args ...any) {
	fmt.Fprintf(k.Stderr, "psudo: "+format+"\n", args...)
}

// Add loads the key at path into the session's ssh-agent for lifetime and
// returns psudo's exit code: 0, ExitCancelled, ExitAuthFailed (WRONG
// PASSPHRASE), ExitNoProvider (no dialog), ExitUsage or 1.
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
	label := KeyLabel(abs)
	data, err := readKeyFile(abs)
	if err != nil {
		k.fail("%s is not an SSH private key file psudo can read", label)
		return ExitUsage
	}
	defer prompt.Zero(data)
	key, err := ssh.ParseRawPrivateKey(data)
	var missing *ssh.PassphraseMissingError
	locked := errors.As(err, &missing)
	if err != nil && !locked {
		k.fail("%s is not an SSH private key psudo can load (%v); add it with ssh-add in a terminal", label, err)
		return ExitUsage
	}

	// The agent is verified before anything is asked.
	ag, err := connectSessionAgent(ctx, k.Launchctl, k.UID)
	if err != nil {
		k.fail("%s. The key was not loaded.", err)
		return 1
	}
	defer ag.conn.Close()

	if locked {
		minutes := (lifetime + time.Minute - 1) / time.Minute
		text := "Key: " + label + "\nOn: this computer\n" + prompt.UserLine(cache.Account()) +
			"\nAgent: " + agentProgram + " (pid " + fmt.Sprint(ag.pid) + ", this login session's)" +
			"\n\nThe SSH key " + label + " is locked. Its passphrase unlocks it and loads it into ssh-agent for " +
			fmt.Sprintf("%d minute(s)", minutes) + ". Until then, any program running as you (ssh, scp, rsync, git) " +
			"can use the key without asking."
		pass, err := k.Ask(ctx, prompt.Request{Title: k.Title, Text: text, Timeout: prompt.DefaultTimeout})
		switch {
		case errors.Is(err, prompt.ErrNoProvider):
			k.fail("no password dialog is available (a logged-in desktop session is required)")
			return ExitNoProvider
		case err != nil:
			k.fail("the passphrase dialog was cancelled or timed out; the key was not loaded")
			return ExitCancelled
		}
		key, err = ssh.ParseRawPrivateKeyWithPassphrase(data, pass)
		prompt.Zero(pass)
		switch {
		case errors.Is(err, x509.IncorrectPasswordError):
			k.fail("WRONG PASSPHRASE: that passphrase does not unlock the SSH key %s. The key was not loaded.", label)
			return ExitAuthFailed
		case err != nil:
			k.fail("cannot unlock the SSH key %s (%v); the key was not loaded", label, err)
			return 1
		}
	}
	added := agent.AddedKey{PrivateKey: key, Comment: keyComment(abs), LifetimeSecs: uint32(lifetime / time.Second)}
	ag.conn.SetDeadline(time.Now().Add(30 * time.Second))
	if err := agent.NewClient(ag.conn).Add(added); err != nil {
		k.fail("the session's ssh-agent did not take the SSH key %s (%v)", label, err)
		return 1
	}
	fmt.Fprintf(k.Stdout, "psudo: loaded the SSH key %s into this login session's ssh-agent for %s; ssh, scp, rsync "+
		"and git use it until then (ssh-add -d %s removes it sooner)\n", label, lifetime, abs)
	if sock := envValue(k.Env, "SSH_AUTH_SOCK"); sock != ag.socket {
		fmt.Fprintf(k.Stdout, "psudo: note: SSH_AUTH_SOCK here is %q, not the session's agent (%s), so commands "+
			"run with it will not see the key\n", sock, ag.socket)
	}
	return 0
}

// readKeyFile reads a key file once: a regular file (opened without
// blocking, so a FIFO or device cannot hold psudo up) of at most maxKeyFile.
func readKeyFile(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxKeyFile {
		return nil, errors.New("not a key file")
	}
	return io.ReadAll(io.LimitReader(f, maxKeyFile))
}

// keyComment is the comment ssh-add would show: the one in <key>.pub, else
// the file's path.
func keyComment(path string) string {
	if data, err := readKeyFile(path + ".pub"); err == nil {
		if fields := strings.Fields(string(data)); len(fields) >= 3 {
			return strings.Join(fields[2:], " ")
		}
	}
	return path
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
