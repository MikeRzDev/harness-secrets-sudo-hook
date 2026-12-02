//go:build !darwin && !linux

package runner

import "errors"

var errNoPeer = errors.New("cannot verify an ssh-agent on this system")

func peerPID(int) (int, error)    { return 0, errNoPeer }
func exePath(int) (string, error) { return "", errNoPeer }
