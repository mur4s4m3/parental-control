//go:build !linux

package ipc

import (
	"errors"
	"net"
)

func peerUID(*net.UnixConn) (uint32, error) {
	return 0, errors.New("ipc: peer credentials are only supported on Linux")
}
