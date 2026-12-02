package runner

import (
	"syscall"
	"unsafe"
)

// peerPID is the process at the other end of a Unix socket (LOCAL_PEERPID).
func peerPID(fd int) (int, error) {
	const solLocal, localPeerPID = 0, 2
	return syscall.GetsockoptInt(fd, solLocal, localPeerPID)
}

// exePath is the executable the kernel records for pid (proc_pidpath, via
// the proc_info system call), which renaming the process does not change.
func exePath(pid int) (string, error) {
	buf := make([]byte, 4096)
	const procInfoCallPidinfo, procPidpathinfo = 2, 11
	_, _, errno := syscall.Syscall6(syscall.SYS_PROC_INFO, procInfoCallPidinfo, uintptr(pid), procPidpathinfo, 0,
		uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if errno != 0 {
		return "", errno
	}
	for i, b := range buf {
		if b == 0 {
			return string(buf[:i]), nil
		}
	}
	return "", syscall.ENAMETOOLONG
}
