package cache

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"regexp"
	"runtime"
	"strings"

	"github.com/MikeRzDev/harness-secrets-sudo-hook/internal/sysbin"
)

// Passwords of accounts on SSH hosts are cached like the local one, with the
// same TTL, each in an entry of its own. An entry is named by HostKey: a hash
// of everything ssh resolves for the destination (ssh -G), which includes the
// account it logs in as, the host name, the port, the proxy and the known-hosts
// files. A cached password is therefore sent only to the account, through the
// connection, it was typed for: another user, another host, or the same alias
// pointed somewhere else by a changed ssh configuration has another key, finds
// no entry, and gets the dialog.

// HostKey is the cache key of the SSH account that config (the output of
// ssh -G for the destination) describes.
func HostKey(config []byte) string {
	sum := sha256.Sum256(config)
	return hex.EncodeToString(sum[:16])
}

var hostKeyRe = regexp.MustCompile(`^[0-9a-f]{32}$`)

// hostApplication keeps host entries apart from the local entry on Linux:
// secret-tool matches every item that has the attributes it is given, so with
// the same application the local lookup could find a host's password.
const hostApplication = "harness-root-hook-ssh"

func hostService(harness, key string) string { return "harness-root-hook." + harness + ".ssh." + key }

func hostAttributes(harness, key string) []string {
	return []string{"application", hostApplication, "harness", harness, "account", Account(), "host", key}
}

// NewHostStore returns the credential-store entry of harness for the SSH
// account with key.
func NewHostStore(harness, key string) (Store, error) {
	if !hostKeyRe.MatchString(key) {
		return nil, errors.New("invalid SSH host cache key")
	}
	switch runtime.GOOS {
	case "darwin":
		return &Keychain{Service: hostService(harness, key), Account: Account(), Exec: Run}, nil
	case "linux":
		return &SecretService{Attributes: hostAttributes(harness, key), Tool: sysbin.Find("secret-tool"), Exec: Run}, nil
	}
	return nil, ErrUnsupported
}

// HostKeys lists the keys of the host entries of harness. It reads
// attributes only.
func HostKeys(harness string) ([]string, error) {
	switch runtime.GOOS {
	case "darwin":
		return keychainHostKeys(harness, Run)
	case "linux":
		return secretServiceHostKeys(harness, sysbin.Find("secret-tool"), Run)
	}
	return nil, ErrUnsupported
}

func keychainHostKeys(harness string, run ExecFunc) ([]string, error) {
	// Without -d, dump-keychain prints attributes only, never secrets.
	res, err := run(securityPath, []string{"dump-keychain"}, nil)
	if err != nil || res.Code != 0 {
		return nil, errors.New("could not list the Keychain entries")
	}
	re := regexp.MustCompile(`"svce"<blob>="` + regexp.QuoteMeta(hostService(harness, "")) + `([0-9a-f]{32})"`)
	return uniqueKeys(re.FindAllStringSubmatch(res.Stdout, -1)), nil
}

func secretServiceHostKeys(harness, tool string, run ExecFunc) ([]string, error) {
	if tool == "" {
		return nil, errors.New("secret-tool is not installed")
	}
	attrs := hostAttributes(harness, "")
	res, err := run(tool, append([]string{"search", "--all"}, attrs[:len(attrs)-2]...), nil)
	if err != nil {
		return nil, err
	}
	if res.Code == 1 && strings.TrimSpace(res.Stderr) == "" {
		return nil, nil
	}
	if res.Code != 0 {
		return nil, errors.New("could not list the Secret Service entries")
	}
	// search prints attributes on stdout or stderr depending on the version.
	re := regexp.MustCompile(`(?m)^attribute\.host = ([0-9a-f]{32})$`)
	return uniqueKeys(re.FindAllStringSubmatch(res.Stdout+"\n"+res.Stderr, -1)), nil
}

func uniqueKeys(matches [][]string) []string {
	seen := map[string]bool{}
	var keys []string
	for _, m := range matches {
		if !seen[m[1]] {
			seen[m[1]] = true
			keys = append(keys, m[1])
		}
	}
	return keys
}

// eachHost runs do on every host entry of harness and returns the first error.
func eachHost(harness string, do func(Store) error) error {
	keys, err := HostKeys(harness)
	if err != nil {
		return err
	}
	var first error
	for _, key := range keys {
		s, err := NewHostStore(harness, key)
		if err == nil {
			err = do(s)
		}
		if err != nil && first == nil {
			first = err
		}
	}
	return first
}

// ClearHosts deletes every cached SSH host password of harness.
func ClearHosts(harness string) error {
	return eachHost(harness, func(s Store) error { return s.Clear() })
}

// PurgeExpiredHosts deletes the SSH host entries of harness that are no
// longer fresh, without reading their secrets on macOS.
func PurgeExpiredHosts(harness string, ttl int, now float64) error {
	return eachHost(harness, func(s Store) error { return PurgeExpired(s, ttl, now) })
}
