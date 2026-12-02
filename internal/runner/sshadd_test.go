package runner

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/MikeRzDev/harness-secrets-sudo-hook/internal/prompt"
)

// testAgent starts an ssh-agent of the test's own (never the user's) and
// returns the environment that names it.
func testAgent(t *testing.T) []string {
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
	sock := filepath.Join(dir, "agent")
	agent := exec.Command("/usr/bin/ssh-agent", "-D", "-a", sock)
	if err := agent.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { agent.Process.Kill(); agent.Wait(); os.RemoveAll(dir) })
	for i := 0; i < 50; i++ {
		if _, err := os.Stat(sock); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	env := []string{"SSH_AUTH_SOCK=" + sock, "PATH=/usr/bin:/bin", "HOME=" + os.Getenv("HOME"),
		"DISPLAY=:0", "SSH_ASKPASS=/bin/false", "SSH_ASKPASS_REQUIRE=force"} // ignored: ssh-add reads stdin
	return env
}

func agentKeys(t *testing.T, env []string) string {
	t.Helper()
	cmd := exec.Command("/usr/bin/ssh-add", "-l")
	cmd.Env = env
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

func adder(env []string, answer string, askErr error, asks *[]prompt.Request) (*KeyAdder, *bytes.Buffer, *bytes.Buffer) {
	var out, errb bytes.Buffer
	return &KeyAdder{Title: "SSH key (test)", SSHAdd: "/usr/bin/ssh-add", KeyGen: "/usr/bin/ssh-keygen", Env: env,
		Ask: func(_ context.Context, req prompt.Request) ([]byte, error) {
			*asks = append(*asks, req)
			if askErr != nil {
				return nil, askErr
			}
			return []byte(answer), nil
		}, Stdout: &out, Stderr: &errb}, &out, &errb
}

func TestSSHAddLocked(t *testing.T) {
	env := testAgent(t)
	key := newKey(t, "open sesame")
	var asks []prompt.Request
	k, out, errb := adder(env, "open sesame", nil, &asks)
	if code := k.Add(context.Background(), key, time.Minute); code != 0 {
		t.Fatalf("exit %d stderr %q", code, errb.String())
	}
	if len(asks) != 1 || !strings.Contains(asks[0].Text, "Key: "+KeyLabel(key)+"\n") ||
		!strings.Contains(asks[0].Text, "into ssh-agent for 1 minute(s)") || !strings.Contains(asks[0].Text, "\nAgent: /usr/bin/ssh-agent (pid ") {
		t.Fatalf("dialog %+v", asks)
	}
	if !strings.Contains(agentKeys(t, env), "psudo-test") || !strings.Contains(out.String(), "for 1m0s") {
		t.Fatalf("agent %q stdout %q", agentKeys(t, env), out.String())
	}
}

// A wrong passphrase is caught before ssh-add runs, so ssh-add can never
// loop on it.
func TestSSHAddWrongPassphrase(t *testing.T) {
	env := testAgent(t)
	key := newKey(t, "open sesame")
	var asks []prompt.Request
	k, _, errb := adder(env, "not it", nil, &asks)
	start := time.Now()
	if code := k.Add(context.Background(), key, time.Minute); code != ExitAuthFailed ||
		!strings.Contains(errb.String(), "WRONG PASSPHRASE") {
		t.Fatalf("exit %d stderr %q", code, errb.String())
	}
	if time.Since(start) > 10*time.Second || strings.Contains(agentKeys(t, env), "psudo-test") {
		t.Fatal("slow, or the key was loaded")
	}
}

func TestSSHAddCancelAndNoDialog(t *testing.T) {
	env := testAgent(t)
	key := newKey(t, "open sesame")
	for err, want := range map[error]int{prompt.ErrCancelled: ExitCancelled, prompt.ErrNoProvider: ExitNoProvider} {
		var asks []prompt.Request
		k, _, _ := adder(env, "", err, &asks)
		if code := k.Add(context.Background(), key, time.Minute); code != want {
			t.Fatalf("%v: exit %d", err, code)
		}
	}
}

// A key without a passphrase is loaded with no dialog.
func TestSSHAddPlainKey(t *testing.T) {
	env := testAgent(t)
	key := newKey(t, "")
	var asks []prompt.Request
	k, _, errb := adder(env, "", errors.New("must not ask"), &asks)
	if code := k.Add(context.Background(), key, time.Minute); code != 0 || len(asks) != 0 ||
		!strings.Contains(agentKeys(t, env), "psudo-test") {
		t.Fatalf("exit %d asks %d stderr %q", code, len(asks), errb.String())
	}
}

// A key goes only to the system's ssh-agent: never to another program that
// answers on SSH_AUTH_SOCK (it could keep the decrypted key), nor through a
// symlink or a socket of another account. Nothing is asked first.
func TestSSHAddRefusesAnAgentItCannotTrust(t *testing.T) {
	testAgent(t) // skips without OpenSSH
	key := newKey(t, "open sesame")
	dir, err := os.MkdirTemp("/tmp", "pf")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	// A fake agent: this test binary, which is not an ssh-agent owned by root.
	fake := filepath.Join(dir, "fake")
	l, err := net.Listen("unix", fake)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	link := filepath.Join(dir, "link")
	os.Symlink(fake, link)
	plain := filepath.Join(dir, "file")
	os.WriteFile(plain, nil, 0o600)
	for name, sock := range map[string]string{"fake agent": fake, "symlink": link, "not a socket": plain,
		"relative": "agent.sock"} {
		var asks []prompt.Request
		k, _, errb := adder([]string{"SSH_AUTH_SOCK=" + sock}, "open sesame", nil, &asks)
		if code := k.Add(context.Background(), key, time.Minute); code == 0 || len(asks) != 0 {
			t.Errorf("%s: exit %d asks %d", name, code, len(asks))
		}
		if name == "fake agent" && !strings.Contains(errb.String(), "not by the system's ssh-agent") {
			t.Errorf("fake agent: stderr %q", errb.String())
		}
	}
}

func TestKeyToolEnvKeepsNothingElseFromTheCaller(t *testing.T) {
	env := keyToolEnv([]string{"SSH_AUTH_SOCK=/evil", "PATH=/evil", "DYLD_INSERT_LIBRARIES=x", "SSH_ASKPASS=/evil",
		"DISPLAY=:0", "HOME=/evil", "LANG=C", "LC_ALL=C"}, "/agent")
	joined := strings.Join(env, "\n")
	for _, want := range []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "SSH_AUTH_SOCK=/agent", "SSH_ASKPASS_REQUIRE=never", "LANG=C", "LC_ALL=C"} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %s in %q", want, env)
		}
	}
	if strings.Contains(joined, "evil") || strings.Contains(joined, "DYLD") || strings.Contains(joined, "DISPLAY") {
		t.Fatalf("caller's environment leaked: %q", env)
	}
}

func TestSSHAddRefusals(t *testing.T) {
	var asks []prompt.Request
	k, _, _ := adder([]string{"PATH=/usr/bin"}, "", nil, &asks)
	key := newKey(t, "")
	for name, code := range map[string]int{
		"no agent":      k.Add(context.Background(), key, time.Minute),
		"no lifetime":   k.Add(context.Background(), key, 0),
		"over a day":    k.Add(context.Background(), key, 25*time.Hour),
		"not a file":    k.Add(context.Background(), t.TempDir(), time.Minute),
		"missing":       k.Add(context.Background(), filepath.Join(t.TempDir(), "none"), time.Minute),
		"a device file": k.Add(context.Background(), "/dev/zero", time.Minute),
	} {
		if code == 0 {
			t.Errorf("%s: accepted", name)
		}
	}
	if len(asks) != 0 {
		t.Fatal("a dialog was shown for a refused request")
	}
}

// TestSessionAgentIsTrusted checks, read-only, that the agent of the session
// running the tests passes checkAgent. Opt-in: PSUDO_TEST_SESSION_AGENT=1.
func TestSessionAgentIsTrusted(t *testing.T) {
	if os.Getenv("PSUDO_TEST_SESSION_AGENT") == "" {
		t.Skip("set PSUDO_TEST_SESSION_AGENT=1 to check this session's ssh-agent")
	}
	a, err := checkAgent(os.Getenv("SSH_AUTH_SOCK"))
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("agent %s pid %d at %s", a.exe, a.pid, a.socket)
}
