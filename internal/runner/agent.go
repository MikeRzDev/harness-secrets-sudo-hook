package runner

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/MikeRzDev/harness-secrets-sudo-hook/internal/cache"
)

// Launchctl is launchd's tool on macOS. psudo --ssh-add asks it which
// ssh-agent the login session runs.
const Launchctl = "/bin/launchctl"

// The ssh-agent macOS starts for every login session: a launchd job defined
// by a system file (protected by System Integrity Protection) that runs the
// system's ssh-agent on a socket launchd creates.
const (
	agentJob     = "com.openssh.ssh-agent"
	agentPlist   = "/System/Library/LaunchAgents/com.openssh.ssh-agent.plist"
	agentProgram = "/usr/bin/ssh-agent"
)

// sessionAgent is the login session's ssh-agent, reached over a connection
// that was verified to end at that agent's process. psudo loads a key over
// this same connection, never by reconnecting to a path.
type sessionAgent struct {
	conn   net.Conn
	socket string
	pid    int
}

// launchdJob is what launchctl print reports about a job.
type launchdJob struct {
	plist, program, socket string
	pid                    int
}

// readJob runs launchctl print for the session's agent job and reads the
// job's definition file, program, process and Listeners socket. Only
// top-level lines (one tab deep) count, so the job's arguments and
// environment cannot pass for them.
func readJob(ctx context.Context, launchctl string, uid int) (launchdJob, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, launchctl, "print", "gui/"+strconv.Itoa(uid)+"/"+agentJob)
	cmd.Env = cache.Identity([]string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin"})
	out, err := cmd.Output()
	if err != nil {
		return launchdJob{}, fmt.Errorf("launchd runs no ssh-agent for this login session (%s)", agentJob)
	}
	var job launchdJob
	inListeners := false
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		line := sc.Text()
		depth := len(line) - len(strings.TrimLeft(line, "\t"))
		text := strings.TrimSpace(line)
		switch {
		case depth == 1 && strings.HasPrefix(text, "path = "):
			job.plist = strings.TrimPrefix(text, "path = ")
		case depth == 1 && strings.HasPrefix(text, "program = "):
			job.program = strings.TrimPrefix(text, "program = ")
		case depth == 1 && strings.HasPrefix(text, "pid = "):
			job.pid, _ = strconv.Atoi(strings.TrimPrefix(text, "pid = "))
		case depth == 2 && text == `"Listeners" = {`:
			inListeners = true
		case inListeners && depth == 3 && strings.HasPrefix(text, "path = ") && job.socket == "":
			job.socket = strings.TrimPrefix(text, "path = ")
		case inListeners && depth <= 2:
			inListeners = false
		}
	}
	return job, nil
}

// connectSessionAgent connects to the login session's ssh-agent and proves
// that the connection ends at it. SSH_AUTH_SOCK is not used: it comes from
// the caller, who could name a program of its own that keeps the decrypted
// key (a real ssh-agent only signs with a key and never gives it back), and
// any path the account owns can be replaced between a check and a connect.
//
//   - launchd's job for the session agent must be the system's, defined by
//     agentPlist and running agentProgram;
//   - psudo connects to the job's Listeners socket and makes one request,
//     so the agent is running and answering on this connection;
//   - the process at the other end of this connection, as the kernel reports
//     it (LOCAL_PEERPID), must be the job's process as launchd reports it,
//     and run agentProgram as the kernel records it (proc_pidpath).
//
// A program running as the user can replace the socket file, but not make
// the job's process answer on a socket of its own, so a replaced socket
// fails the last check.
func connectSessionAgent(ctx context.Context, launchctl string, uid int) (*sessionAgent, error) {
	if launchctl == "" {
		return nil, errors.New("psudo --ssh-add works only on macOS for now: elsewhere it cannot yet tell the " +
			"login session's ssh-agent from one that another program started")
	}
	job, err := readJob(ctx, launchctl, uid)
	if err != nil {
		return nil, err
	}
	if job.plist != agentPlist || job.program != agentProgram || job.socket == "" {
		return nil, fmt.Errorf("launchd's %s job is not the system's ssh-agent (defined by %q, runs %q)",
			agentJob, job.plist, job.program)
	}
	conn, err := net.DialTimeout("unix", job.socket, 5*time.Second)
	if err != nil {
		return nil, fmt.Errorf("cannot reach the session's ssh-agent at %s", job.socket)
	}
	a := &sessionAgent{conn: conn, socket: job.socket}
	fail := func(err error) (*sessionAgent, error) {
		conn.Close()
		return nil, err
	}
	// One request: launchd starts the agent on demand, and its process then
	// answers on this connection.
	if err := requestIdentities(conn); err != nil {
		return fail(fmt.Errorf("the session's ssh-agent at %s did not answer", job.socket))
	}
	running, err := readJob(ctx, launchctl, uid)
	if err != nil || running.plist != agentPlist || running.program != agentProgram || running.pid <= 0 {
		return fail(errors.New("launchd does not report the session's ssh-agent as running"))
	}
	raw, err := conn.(*net.UnixConn).SyscallConn()
	if err != nil {
		return fail(err)
	}
	var perr error
	if err := raw.Control(func(fd uintptr) { a.pid, perr = peerPID(int(fd)) }); err != nil || perr != nil {
		return fail(errors.New("cannot tell which process answers on the session's ssh-agent socket"))
	}
	exe, err := exePath(a.pid)
	if a.pid != running.pid || err != nil || exe != agentProgram {
		return fail(fmt.Errorf("the socket %s is answered by process %d (%s), not by the session's ssh-agent "+
			"(process %d); something replaced it", job.socket, a.pid, exe, running.pid))
	}
	return a, nil
}

// requestIdentities sends SSH_AGENTC_REQUEST_IDENTITIES and reads one reply
// (draft-miller-ssh-agent: a uint32 length, then the message).
func requestIdentities(conn net.Conn) error {
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	defer conn.SetDeadline(time.Time{})
	if _, err := conn.Write([]byte{0, 0, 0, 1, 11}); err != nil {
		return err
	}
	var size [4]byte
	if _, err := io.ReadFull(conn, size[:]); err != nil {
		return err
	}
	n := int(size[0])<<24 | int(size[1])<<16 | int(size[2])<<8 | int(size[3])
	if n <= 0 || n > 1<<20 {
		return errors.New("bad reply")
	}
	reply := make([]byte, n)
	if _, err := io.ReadFull(conn, reply); err != nil {
		return err
	}
	if reply[0] != 12 { // SSH_AGENT_IDENTITIES_ANSWER
		return errors.New("unexpected reply")
	}
	return nil
}

// keyToolEnv is the whole environment of ssh-keygen when psudo checks a
// passphrase: a fixed PATH, the account's own HOME, USER and LOGNAME, the
// given agent ("" for none), and no askpass program or display, so the tool
// takes the passphrase from stdin and nothing else from the caller.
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
