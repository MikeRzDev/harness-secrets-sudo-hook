package runner

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/MikeRzDev/harness-secrets-sudo-hook/internal/prompt"
	"github.com/MikeRzDev/harness-secrets-sudo-hook/internal/shquote"
)

// lab is an ssh-agent of the test's own (never the user's), and a stand-in
// for launchctl that describes it as launchd's session agent job.
type lab struct {
	sock      string
	pid       int
	launchctl string
	job       string // the file the stand-in prints
}

func newLab(t *testing.T) *lab {
	t.Helper()
	for _, p := range []string{"/usr/bin/ssh-agent", "/usr/bin/ssh-add", "/usr/bin/ssh-keygen"} {
		if _, err := os.Stat(p); err != nil {
			t.Skip("OpenSSH client tools are not installed")
		}
	}
	dir, err := os.MkdirTemp("/tmp", "pa") // a socket path must be short
	if err != nil {
		t.Fatal(err)
	}
	l := &lab{sock: filepath.Join(dir, "agent"), launchctl: filepath.Join(dir, "launchctl"), job: filepath.Join(dir, "job")}
	agent := exec.Command("/usr/bin/ssh-agent", "-D", "-a", l.sock)
	if err := agent.Start(); err != nil {
		t.Fatal(err)
	}
	l.pid = agent.Process.Pid
	// Only the PID this test started is ever stopped.
	t.Cleanup(func() { agent.Process.Kill(); agent.Wait(); os.RemoveAll(dir) })
	for i := 0; i < 100; i++ {
		if _, err := os.Stat(l.sock); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	want := fmt.Sprintf("print gui/%d/%s", os.Getuid(), agentJob)
	os.WriteFile(l.launchctl, []byte("#!/bin/sh\n[ \"$*\" = "+shquote.Quote(want)+" ] || exit 113\nexec cat "+
		shquote.Quote(l.job)+"\n"), 0o700)
	l.describe(agentPlist, agentProgram, l.pid, l.sock)
	return l
}

// describe sets what the stand-in launchctl reports, in launchctl print's
// layout.
func (l *lab) describe(plist, program string, pid int, sock string) {
	os.WriteFile(l.job, []byte(fmt.Sprintf("gui/%d/%s = {\n\tactive count = 1\n\tpath = %s\n\ttype = LaunchAgent\n"+
		"\tstate = running\n\n\tprogram = %s\n\targuments = {\n\t\t%s\n\t\t-l\n\t}\n\n\tpid = %d\n"+
		"\tsockets = {\n\t\t\"Listeners\" = {\n\t\t\ttype = stream\n\t\t\tpath = %s\n\t\t}\n\t}\n}\n",
		os.Getuid(), agentJob, plist, program, program, pid, sock)), 0o600)
}

func (l *lab) keys(t *testing.T) string {
	t.Helper()
	cmd := exec.Command("/usr/bin/ssh-add", "-l")
	cmd.Env = []string{"SSH_AUTH_SOCK=" + l.sock}
	out, _ := cmd.CombinedOutput()
	return string(out)
}

func newKey(t *testing.T, pass string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "id key")
	if out, err := exec.Command("/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", pass, "-C", "psudo-test", "-f", path).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	return path
}

func (l *lab) adder(answer string, askErr error, asks *[]prompt.Request) (*KeyAdder, *bytes.Buffer, *bytes.Buffer) {
	var out, errb bytes.Buffer
	return &KeyAdder{Title: "SSH key (test)", Launchctl: l.launchctl, UID: os.Getuid(),
		Env: []string{"SSH_AUTH_SOCK=" + l.sock},
		Ask: func(_ context.Context, req prompt.Request) ([]byte, error) {
			*asks = append(*asks, req)
			if askErr != nil {
				return nil, askErr
			}
			return []byte(answer), nil
		}, Stdout: &out, Stderr: &errb}, &out, &errb
}

func TestSSHAddLocked(t *testing.T) {
	l := newLab(t)
	key := newKey(t, "open sesame")
	var asks []prompt.Request
	k, out, errb := l.adder("open sesame", nil, &asks)
	if code := k.Add(context.Background(), key, time.Minute); code != 0 {
		t.Fatalf("exit %d stderr %q", code, errb.String())
	}
	if len(asks) != 1 || !strings.Contains(asks[0].Text, "Key: "+KeyLabel(key)+"\n") ||
		!strings.Contains(asks[0].Text, "into ssh-agent for 1 minute(s)") ||
		!strings.Contains(asks[0].Text, fmt.Sprintf("\nAgent: /usr/bin/ssh-agent (pid %d, ", l.pid)) {
		t.Fatalf("dialog %+v", asks)
	}
	if !strings.Contains(l.keys(t), "psudo-test") || !strings.Contains(out.String(), "for 1m0s") ||
		strings.Contains(out.String(), "note:") {
		t.Fatalf("agent %q stdout %q", l.keys(t), out.String())
	}
}

// A wrong passphrase is caught at once and nothing reaches the agent.
func TestSSHAddWrongPassphrase(t *testing.T) {
	l := newLab(t)
	key := newKey(t, "open sesame")
	var asks []prompt.Request
	k, _, errb := l.adder("not it", nil, &asks)
	if code := k.Add(context.Background(), key, time.Minute); code != ExitAuthFailed ||
		!strings.Contains(errb.String(), "WRONG PASSPHRASE") {
		t.Fatalf("exit %d stderr %q", code, errb.String())
	}
	if strings.Contains(l.keys(t), "psudo-test") {
		t.Fatal("the key was loaded")
	}
}

func TestSSHAddCancelAndNoDialog(t *testing.T) {
	l := newLab(t)
	key := newKey(t, "open sesame")
	for err, want := range map[error]int{prompt.ErrCancelled: ExitCancelled, prompt.ErrNoProvider: ExitNoProvider} {
		var asks []prompt.Request
		k, _, _ := l.adder("", err, &asks)
		if code := k.Add(context.Background(), key, time.Minute); code != want {
			t.Fatalf("%v: exit %d", err, code)
		}
	}
}

// A key without a passphrase is loaded with no dialog; a caller whose
// SSH_AUTH_SOCK is elsewhere is told the key went to the session's agent.
func TestSSHAddPlainKey(t *testing.T) {
	l := newLab(t)
	key := newKey(t, "")
	var asks []prompt.Request
	k, out, errb := l.adder("", errors.New("must not ask"), &asks)
	k.Env = []string{"SSH_AUTH_SOCK=/elsewhere"}
	if code := k.Add(context.Background(), key, time.Minute); code != 0 || len(asks) != 0 ||
		!strings.Contains(l.keys(t), "psudo-test") || !strings.Contains(out.String(), `SSH_AUTH_SOCK here is "/elsewhere"`) {
		t.Fatalf("exit %d asks %d stdout %q stderr %q", code, len(asks), out.String(), errb.String())
	}
}

// The key goes only to the session's agent, over a connection proven to end
// at that agent's process. Nothing is asked when that cannot be proven.
func TestSSHAddRefusesAnAgentItCannotTrust(t *testing.T) {
	l := newLab(t)
	key := newKey(t, "open sesame")
	// Another program answering on a socket (as when the socket file was
	// replaced): this test process.
	fakeDir, err := os.MkdirTemp("/tmp", "pf")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(fakeDir)
	fake := filepath.Join(fakeDir, "s")
	ln, err := net.Listen("unix", fake)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { // answers like an agent with no keys
				defer c.Close()
				buf := make([]byte, 5)
				if _, err := c.Read(buf); err == nil {
					c.Write([]byte{0, 0, 0, 5, 12, 0, 0, 0, 0})
				}
			}()
		}
	}()
	for name, set := range map[string]func(){
		"another job definition":             func() { l.describe("/Users/x/Library/LaunchAgents/evil.plist", agentProgram, l.pid, l.sock) },
		"another program":                    func() { l.describe(agentPlist, "/tmp/agent", l.pid, l.sock) },
		"socket answered by another process": func() { l.describe(agentPlist, agentProgram, l.pid, fake) },
		"job pid not the answering process":  func() { l.describe(agentPlist, agentProgram, os.Getpid(), l.sock) },
		"no socket":                          func() { l.describe(agentPlist, agentProgram, l.pid, "") },
	} {
		set()
		var asks []prompt.Request
		k, _, errb := l.adder("open sesame", nil, &asks)
		if code := k.Add(context.Background(), key, time.Minute); code == 0 || len(asks) != 0 {
			t.Errorf("%s: exit %d asks %d", name, code, len(asks))
		}
		if !strings.Contains(errb.String(), "The key was not loaded.") {
			t.Errorf("%s: stderr %q", name, errb.String())
		}
	}
	l.describe(agentPlist, agentProgram, l.pid, l.sock)
	var asks []prompt.Request
	k, _, errb := l.adder("open sesame", nil, &asks)
	k.Launchctl = ""
	if code := k.Add(context.Background(), key, time.Minute); code == 0 || len(asks) != 0 ||
		!strings.Contains(errb.String(), "works only on macOS") {
		t.Fatalf("no launchd: exit %d stderr %q", code, errb.String())
	}
	if strings.Contains(l.keys(t), "psudo-test") {
		t.Fatal("a key was loaded")
	}
}

func TestSSHAddRefusals(t *testing.T) {
	l := newLab(t)
	var asks []prompt.Request
	k, _, _ := l.adder("", nil, &asks)
	key := newKey(t, "")
	notKey := filepath.Join(t.TempDir(), "notes")
	os.WriteFile(notKey, []byte("hello"), 0o600)
	for name, code := range map[string]int{
		"no lifetime":   k.Add(context.Background(), key, 0),
		"over a day":    k.Add(context.Background(), key, 25*time.Hour),
		"a directory":   k.Add(context.Background(), t.TempDir(), time.Minute),
		"missing":       k.Add(context.Background(), filepath.Join(t.TempDir(), "none"), time.Minute),
		"a device file": k.Add(context.Background(), "/dev/zero", time.Minute),
		"not a key":     k.Add(context.Background(), notKey, time.Minute),
	} {
		if code != ExitUsage {
			t.Errorf("%s: exit %d", name, code)
		}
	}
	if len(asks) != 0 || strings.Contains(l.keys(t), "psudo-test") {
		t.Fatal("a dialog was shown or a key loaded for a refused request")
	}
}

func TestKeyToolEnvKeepsNothingElseFromTheCaller(t *testing.T) {
	env := keyToolEnv([]string{"SSH_AUTH_SOCK=/evil", "PATH=/evil", "DYLD_INSERT_LIBRARIES=x", "SSH_ASKPASS=/evil",
		"DISPLAY=:0", "HOME=/evil", "LANG=C", "LC_ALL=C"}, "")
	joined := strings.Join(env, "\n")
	for _, want := range []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "SSH_ASKPASS_REQUIRE=never", "LANG=C", "LC_ALL=C"} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %s in %q", want, env)
		}
	}
	if strings.Contains(joined, "evil") || strings.Contains(joined, "DYLD") || strings.Contains(joined, "DISPLAY") ||
		strings.Contains(joined, "SSH_AUTH_SOCK") {
		t.Fatalf("caller's environment leaked: %q", env)
	}
}

// TestSessionAgentIsTrusted checks that this login session's agent passes
// connectSessionAgent, with one harmless request (list keys); it changes
// nothing. Opt-in, macOS: PSUDO_TEST_SESSION_AGENT=1.
func TestSessionAgentIsTrusted(t *testing.T) {
	if os.Getenv("PSUDO_TEST_SESSION_AGENT") == "" {
		t.Skip("set PSUDO_TEST_SESSION_AGENT=1 to check this session's ssh-agent")
	}
	a, err := connectSessionAgent(context.Background(), Launchctl, os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	a.conn.Close()
	t.Logf("session agent pid %d at %s", a.pid, a.socket)
}
