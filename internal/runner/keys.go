package runner

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/MikeRzDev/harness-secrets-sudo-hook/internal/prompt"
	"github.com/MikeRzDev/harness-secrets-sudo-hook/internal/shquote"
)

// acceptsRe is the line ssh -v logs when the server would accept a key
// (sshconnect2.c, format_identity): the key file, its type, its fingerprint,
// then words such as "explicit" and "agent" (ssh-agent holds the key).
var acceptsRe = regexp.MustCompile(`^debug1: Server accepts key: (.+) \S+ \S+:\S+((?: [a-z]+)*)\r?$`)

// maxLockedKeys leaves a field of the form for the sudo password.
const maxLockedKeys = 3

// lockedKeys reads the log of ssh's key-only check (BatchMode, -v) and
// returns the key files a passphrase is needed for: the server said it would
// accept the key, ssh-agent does not hold it, and the file is encrypted. In
// BatchMode ssh then gives the key up without asking, which is why that
// check failed. Nothing is asked when no such key is found.
func lockedKeys(log []byte) []string {
	var keys []string
	seen := map[string]bool{}
	for _, line := range strings.Split(string(log), "\n") {
		m := acceptsRe.FindStringSubmatch(line)
		if m == nil || seen[m[1]] || strings.Contains(m[2]+" ", " agent ") || strings.Contains(m[2]+" ", " token ") {
			continue
		}
		seen[m[1]] = true
		if filepath.IsAbs(m[1]) && encryptedKey(m[1]) && len(keys) < maxLockedKeys {
			keys = append(keys, m[1])
		}
	}
	return keys
}

// encryptedKey reports whether the private key file at path needs a
// passphrase: an OpenSSH key whose cipher is not "none", or a PEM key marked
// ENCRYPTED. Anything else (unreadable, another format) reports false, and
// ssh's own prompt, if any, then comes as a separate dialog.
func encryptedKey(path string) bool {
	// Only a regular file is read. O_NONBLOCK keeps a FIFO or a device in
	// its place from holding psudo up before the check below.
	if info, err := os.Stat(path); err != nil || !info.Mode().IsRegular() {
		return false
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return false
	}
	defer f.Close()
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
		return false
	}
	data, _ := io.ReadAll(io.LimitReader(f, 64<<10))
	const begin, end = "-----BEGIN OPENSSH PRIVATE KEY-----", "-----END OPENSSH PRIVATE KEY-----"
	if i := bytes.Index(data, []byte(begin)); i >= 0 {
		body := data[i+len(begin):]
		if j := bytes.Index(body, []byte(end)); j >= 0 {
			body = body[:j]
		}
		raw, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(string(body)), ""))
		const magic = "openssh-key-v1\x00"
		if err != nil || !bytes.HasPrefix(raw, []byte(magic)) || len(raw) < len(magic)+4 {
			return false
		}
		raw = raw[len(magic):]
		n := binary.BigEndian.Uint32(raw)
		if uint64(n) > uint64(len(raw)-4) {
			return false
		}
		return string(raw[4:4+n]) != "none"
	}
	return bytes.Contains(data, []byte("Proc-Type: 4,ENCRYPTED")) ||
		bytes.Contains(data, []byte("-----BEGIN ENCRYPTED PRIVATE KEY-----"))
}

// readLog reads the log ssh wrote with -E ("" when there is none).
func readLog(path string) []byte {
	if path == "" {
		return nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	data, _ := io.ReadAll(io.LimitReader(f, 1<<20))
	return data
}

// prefixedRe reads the OpenSSH version from ssh -V.
var prefixedRe = regexp.MustCompile(`^OpenSSH_(\d+)\.(\d+)`)

// promptsArePrefixed reports whether ssh is OpenSSH 8.4 or later, which puts
// "(user@host) " before every prompt a server sends (keyboard-interactive).
// A server then cannot send a prompt that reads like ssh's own "Enter
// passphrase for key …", so psudo answers that prompt from its form only
// then. Otherwise each of ssh's prompts gets a dialog of its own, as before.
func (r *Runner) promptsArePrefixed(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, r.SSH, "-V")
	cmd.Env = r.SSHEnv
	out, _ := cmd.CombinedOutput()
	m := prefixedRe.FindStringSubmatch(string(out))
	if m == nil {
		return false
	}
	major, _ := strconv.Atoi(m[1])
	minor, _ := strconv.Atoi(m[2])
	return major > 8 || (major == 8 && minor >= 4)
}

// KeyLabel is how a key file is named in a dialog: in the home folder as ~/…
func KeyLabel(path string) string {
	if home, err := os.UserHomeDir(); err == nil && home != "/" && strings.HasPrefix(path, home+"/") {
		path = "~" + path[len(home):]
	}
	return shquote.VisibleLine(path)
}

// checkPassphrase reports whether pass unlocks the key at path: ssh-keygen -y
// reads it from stdin (it has no terminal, and may not ask any other way) and
// prints only the public key.
func (r *Runner) checkPassphrase(ctx context.Context, path string, pass []byte) bool {
	if r.KeyGen == "" {
		return true // ssh itself is the check
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, r.KeyGen, "-y", "-f", path)
	env := []string{"SSH_ASKPASS_REQUIRE=never"}
	for _, kv := range r.SSHEnv {
		name, _, _ := strings.Cut(kv, "=")
		if name != "DISPLAY" && name != "WAYLAND_DISPLAY" && name != "SSH_ASKPASS_REQUIRE" {
			env = append(env, kv)
		}
	}
	cmd.Env = env
	cmd.Stdin = bytes.NewReader(append(append([]byte{}, pass...), '\n'))
	cmd.Stdout, cmd.Stderr = io.Discard, io.Discard
	// A session of its own has no terminal, so ssh-keygen reads stdin.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	return cmd.Run() == nil
}

// keySocket is where psudo's askpass mode, started by ssh during one
// interactive login, gets the passphrases typed in psudo's form. It sits in
// the private control directory, named after that login's one-time token.
func keySocket(dir, token string) string { return filepath.Join(dir, "k-"+token[:32]) }

// passphrasePromptRe is ssh's prompt for a key passphrase (sshconnect2.c,
// load_identity_file). ssh cuts the file name at 100 bytes.
var passphrasePromptRe = regexp.MustCompile(`^Enter passphrase for key '(.*)': ?$`)

// keyServer answers each key's passphrase once, to the askpass prompt that
// names that key.
type keyServer struct {
	mu   sync.Mutex
	keys map[string][]byte
	l    net.Listener
	path string
}

func listenKeys(dir, token string) (*keyServer, error) {
	path := keySocket(dir, token)
	l, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		l.Close()
		return nil, err
	}
	s := &keyServer{keys: map[string][]byte{}, l: l, path: path}
	go s.serve()
	return s, nil
}

func (s *keyServer) serve() {
	for {
		c, err := s.l.Accept()
		if err != nil {
			return
		}
		go s.answer(c)
	}
}

func (s *keyServer) answer(c net.Conn) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	line, err := bufio.NewReader(io.LimitReader(c, 4096)).ReadString('\n')
	if err != nil {
		return
	}
	pass, ok := s.take(strings.TrimSuffix(line, "\n"))
	if !ok {
		c.Write([]byte("-\n"))
		return
	}
	c.Write(append(append([]byte("+"), pass...), '\n'))
	prompt.Zero(pass)
}

// take returns, once, the passphrase of the key ssh's prompt names.
func (s *keyServer) take(sshPrompt string) ([]byte, bool) {
	m := passphrasePromptRe.FindStringSubmatch(sshPrompt)
	if m == nil {
		return nil, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for path, pass := range s.keys {
		if m[1] == path || (len(path) > 100 && m[1] == path[:100]) {
			delete(s.keys, path)
			return pass, true
		}
	}
	return nil, false
}

func (s *keyServer) add(path string, pass []byte) {
	s.mu.Lock()
	s.keys[path] = pass
	s.mu.Unlock()
}

func (s *keyServer) close() {
	s.l.Close()
	os.Remove(s.path)
	s.mu.Lock()
	for path, pass := range s.keys {
		prompt.Zero(pass)
		delete(s.keys, path)
	}
	s.mu.Unlock()
}

// KeyPassphrase is psudo's askpass mode asking the runner for the passphrase
// of the key ssh's prompt names, typed in psudo's form. ok is false when the
// prompt is not for a key passphrase or the runner has none for that key;
// ssh's prompt is then shown in a dialog of its own.
func KeyPassphrase(dir, token, sshPrompt string) ([]byte, bool) {
	if !passphrasePromptRe.MatchString(sshPrompt) || len(token) < 32 {
		return nil, false
	}
	c, err := net.DialTimeout("unix", keySocket(dir, token), 5*time.Second)
	if err != nil {
		return nil, false
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := c.Write([]byte(sshPrompt + "\n")); err != nil {
		return nil, false
	}
	reply, err := bufio.NewReader(io.LimitReader(c, 64<<10)).ReadBytes('\n')
	if err != nil || len(reply) < 2 || reply[0] != '+' {
		prompt.Zero(reply)
		return nil, false
	}
	pass := append([]byte{}, reply[1:len(reply)-1]...)
	prompt.Zero(reply)
	return pass, true
}

var errNoForm = errors.New("no form")

// unlockKeys asks, in one dialog, for the passphrase of each locked key and,
// when sudo is not nil, for the sudo password sudo describes. It checks each
// passphrase against its key before anything connects, and hands them to
// the login through ks. It returns the sudo password (nil when not asked).
// errNoForm means the form could not be shown here and nothing was asked:
// ssh's own prompts then come as separate dialogs, as before.
func (r *Runner) unlockKeys(ctx context.Context, host string, keys []string, sudo *prompt.Request, ks *keyServer) ([]byte, error) {
	user := r.Account(ctx, host)
	labels := make([]string, len(keys))
	var fields []string
	for i, k := range keys {
		labels[i] = KeyLabel(k)
		fields = append(fields, "Passphrase of SSH key "+labels[i])
	}
	title, command := r.LoginTitle, ""
	if sudo != nil {
		title, command = sudo.Title, sudo.Command
		if sudo.User != "" {
			fields = append(fields, "Sudo password of "+shquote.VisibleLine(sudo.User)+" on "+host)
		} else {
			fields = append(fields, "Sudo password on "+host)
		}
	}
	if title == "" {
		title = r.Title
	}
	form := prompt.Form{Title: title, Text: prompt.KeysMessage(host, user, labels, command), Fields: fields,
		Timeout: prompt.DefaultTimeout}
	var answers [][]byte
	var err error
	switch {
	case r.AskForm != nil:
		answers, err = r.AskForm(ctx, form)
	case r.Ask != nil:
		answers, err = prompt.AskEach(ctx, r.Ask, form)
	default:
		return nil, errNoForm
	}
	if err != nil {
		return nil, err
	}
	if len(answers) != len(fields) {
		prompt.Zero(answers...)
		return nil, prompt.ErrCancelled
	}
	for i, k := range keys {
		if !r.checkPassphrase(ctx, k, answers[i]) {
			prompt.Zero(answers...)
			return nil, &wrongPassphrase{label: labels[i]}
		}
	}
	for i, k := range keys {
		ks.add(k, answers[i])
	}
	if sudo != nil {
		return answers[len(keys)], nil
	}
	return nil, nil
}

type wrongPassphrase struct{ label string }

func (w *wrongPassphrase) Error() string { return "wrong passphrase for " + w.label }
