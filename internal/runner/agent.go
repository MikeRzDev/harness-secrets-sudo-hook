package runner

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/MikeRzDev/harness-secrets-sudo-hook/internal/cache"
)

// agent is the ssh-agent psudo --ssh-add loads a key into, as verified by
// checkAgent.
type agent struct {
	socket string
	pid    int
	exe    string
	dev    uint64
	ino    uint64
}

// checkAgent verifies the ssh-agent named by SSH_AUTH_SOCK before a key goes
// to it. SSH_AUTH_SOCK comes from the caller, who could name a program of its
// own that keeps the decrypted key; a real ssh-agent only signs with a key and
// never gives it back. So:
//   - the path is a socket (not a symlink) owned by this account;
//   - the process that answers on it, as the kernel reports it (LOCAL_PEERPID
//     on macOS, SO_PEERCRED on Linux), runs an ssh-agent binary owned by root,
//     in a directory owned by root, neither writable by anyone else. The
//     binary comes from the kernel's record of the process (proc_pidpath,
//     /proc/<pid>/exe), which a process cannot rename.
func checkAgent(socket string) (*agent, error) {
	if socket == "" || !filepath.IsAbs(socket) {
		return nil, errors.New("no ssh-agent to load the key into: SSH_AUTH_SOCK is not set")
	}
	a := &agent{socket: socket}
	var err error
	if a.dev, a.ino, err = socketID(socket); err != nil {
		return nil, err
	}
	c, err := net.DialTimeout("unix", socket, 5*time.Second)
	if err != nil {
		return nil, fmt.Errorf("cannot reach the ssh-agent at %s", socket)
	}
	defer c.Close()
	raw, err := c.(*net.UnixConn).SyscallConn()
	if err != nil {
		return nil, err
	}
	var perr error
	if err := raw.Control(func(fd uintptr) { a.pid, perr = peerPID(int(fd)) }); err != nil || perr != nil || a.pid <= 0 {
		return nil, fmt.Errorf("cannot tell which program answers on %s", socket)
	}
	if a.exe, err = exePath(a.pid); err != nil || a.exe == "" {
		return nil, fmt.Errorf("cannot tell which program answers on %s", socket)
	}
	if filepath.Base(a.exe) != "ssh-agent" || !rootOwned(a.exe) || !rootOwned(filepath.Dir(a.exe)) {
		return nil, fmt.Errorf("SSH_AUTH_SOCK (%s) is answered by %s, not by the system's ssh-agent; psudo loads keys "+
			"only into an ssh-agent installed by root", socket, a.exe)
	}
	return a, nil
}

// unchanged reports whether a's socket is still the one checked.
func (a *agent) unchanged() bool {
	dev, ino, err := socketID(a.socket)
	return err == nil && dev == a.dev && ino == a.ino
}

// socketID returns the device and inode of the socket at path, which must be
// a socket owned by this account.
func socketID(path string) (uint64, uint64, error) {
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&os.ModeSocket == 0 {
		return 0, 0, fmt.Errorf("SSH_AUTH_SOCK (%s) is not a socket", path)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != os.Getuid() {
		return 0, 0, fmt.Errorf("SSH_AUTH_SOCK (%s) is not owned by this account", path)
	}
	return uint64(st.Dev), uint64(st.Ino), nil
}

// rootOwned reports whether path is owned by root and writable by no one
// else.
func rootOwned(path string) bool {
	info, err := os.Stat(path)
	if err != nil {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Uid == 0 && info.Mode().Perm()&0o022 == 0
}

// keyToolEnv is the whole environment of ssh-add and ssh-keygen for psudo
// --ssh-add: a fixed PATH, the account's own HOME, USER and LOGNAME, the
// verified agent ("" for none), and no askpass program or display, so the
// tools take the passphrase from stdin and nothing else from the caller.
func keyToolEnv(environ []string, socket string) []string {
	env := []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "SSH_ASKPASS_REQUIRE=never"}
	if socket != "" {
		env = append(env, "SSH_AUTH_SOCK="+socket)
	}
	for _, kv := range environ {
		name, _, _ := strings.Cut(kv, "=")
		if name == "LANG" || strings.HasPrefix(name, "LC_") {
			env = append(env, kv)
		}
	}
	return cache.Identity(env)
}
