package runner

import (
	"os"
	"strconv"
	"syscall"
)

// peerPID is the process at the other end of a Unix socket (SO_PEERCRED).
func peerPID(fd int) (int, error) {
	cred, err := syscall.GetsockoptUcred(fd, syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	if err != nil {
		return 0, err
	}
	return int(cred.Pid), nil
}

// exePath is the executable the kernel records for pid (/proc/<pid>/exe),
// which renaming the process does not change.
func exePath(pid int) (string, error) {
	return os.Readlink("/proc/" + strconv.Itoa(pid) + "/exe")
}
