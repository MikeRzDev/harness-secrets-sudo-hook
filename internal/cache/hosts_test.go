package cache

import (
	"reflect"
	"strings"
	"testing"
)

func TestHostKey(t *testing.T) {
	a := HostKey([]byte("host prod\nuser bob\nhostname 10.0.0.5\n"))
	if !hostKeyRe.MatchString(a) || a != HostKey([]byte("host prod\nuser bob\nhostname 10.0.0.5\n")) {
		t.Fatalf("key %q", a)
	}
	for _, other := range []string{"host prod\nuser alice\nhostname 10.0.0.5\n", "host prod\nuser bob\nhostname 10.0.0.6\n"} {
		if HostKey([]byte(other)) == a {
			t.Fatalf("%q has the same key", other)
		}
	}
	if _, err := NewHostStore("claude-code", "../x"); err == nil {
		t.Fatal("a key that is not a hash was accepted")
	}
}

// On Linux, secret-tool finds every item that has the attributes it is
// given: the local lookup must not be able to match a host entry.
func TestHostAttributesAreApartFromTheLocalEntry(t *testing.T) {
	local := NewSecretService("claude-code", nil).Attributes
	host := hostAttributes("claude-code", strings.Repeat("a", 32))
	for i := 0; i+1 < len(local); i += 2 {
		if local[i] == "application" && local[i+1] == host[1] {
			t.Fatalf("local %q and host %q share the application", local, host)
		}
	}
}

func TestHostKeysListAttributesOnly(t *testing.T) {
	k1, k2 := strings.Repeat("a", 32), strings.Repeat("b", 32)
	dump := `keychain: "/Users/me/Library/Keychains/login.keychain-db"
    "svce"<blob>="harness-root-hook.claude-code.ssh.` + k1 + `"
    "svce"<blob>="harness-root-hook.claude-code"
    "svce"<blob>="harness-root-hook.codex.ssh.` + k2 + `"
    "svce"<blob>="harness-root-hook.claude-code.ssh.` + k1 + `"
    "svce"<blob>="harness-root-hook.claude-code.ssh.` + k2 + `"
`
	var argv []string
	keys, err := keychainHostKeys("claude-code", func(name string, args []string, _ []byte) (Result, error) {
		argv = append([]string{name}, args...)
		return Result{Stdout: dump}, nil
	})
	if err != nil || !reflect.DeepEqual(keys, []string{k1, k2}) || !reflect.DeepEqual(argv, []string{securityPath, "dump-keychain"}) {
		t.Fatalf("keys %q err %v argv %q", keys, err, argv)
	}

	out := "[/1]\nlabel = Harness sudo password\nattribute.application = harness-root-hook-ssh\nattribute.host = " + k2 + "\n"
	keys, err = secretServiceHostKeys("codex", "/usr/bin/secret-tool", func(name string, args []string, _ []byte) (Result, error) {
		argv = append([]string{name}, args...)
		return Result{Stderr: out}, nil
	})
	want := append([]string{"/usr/bin/secret-tool", "search", "--all"}, hostAttributes("codex", "")[:6]...)
	if err != nil || !reflect.DeepEqual(keys, []string{k2}) || !reflect.DeepEqual(argv, want) {
		t.Fatalf("keys %q err %v argv %q", keys, err, argv)
	}
	if keys, err := secretServiceHostKeys("codex", "/usr/bin/secret-tool", func(string, []string, []byte) (Result, error) {
		return Result{Code: 1}, nil
	}); err != nil || keys != nil {
		t.Fatalf("no items: keys %q err %v", keys, err)
	}
}
