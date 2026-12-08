// Package sdnotify sends readiness and watchdog notifications to systemd.
//
// It speaks the sd_notify protocol directly (a datagram to $NOTIFY_SOCKET) so
// the daemon has no dependency on a systemd library. When the daemon is not
// running under systemd the calls are no-ops.
package sdnotify

import (
	"net"
	"os"
	"sync"
)

var (
	mu     sync.Mutex
	addr   string
	conn   *net.UnixConn
	failed bool
)

func socketAddr() string {
	mu.Lock()
	defer mu.Unlock()
	if failed {
		return ""
	}
	if addr != "" {
		return addr
	}
	name := os.Getenv("NOTIFY_SOCKET")
	if name == "" {
		failed = true
		return ""
	}
	// Abstract socket (@name) or filesystem socket.
	if name[0] == '@' {
		name = "\x00" + name[1:]
	}
	addr = name
	return addr
}

// Notify sends a state string to systemd. Unknown states are ignored by
// systemd, so callers can send any of READY=1, WATCHDOG=1, STOPPING=1, ...
func Notify(state string) {
	name := socketAddr()
	if name == "" {
		return
	}
	mu.Lock()
	defer mu.Unlock()
	if conn == nil {
		c, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: name, Net: "unixgram"})
		if err != nil {
			// Keep trying on future calls; the socket may appear later.
			return
		}
		conn = c
	}
	_, _ = conn.Write([]byte(state))
}

// Ready tells systemd the service is ready to accept connections.
func Ready() { Notify("READY=1") }

// Watchdog tells systemd the service is still alive.
func Watchdog() { Notify("WATCHDOG=1") }

// Stopping tells systemd the service is shutting down.
func Stopping() { Notify("STOPPING=1") }

// Status sets a human-readable status line in systemctl status.
func Status(msg string) { Notify("STATUS=" + msg) }
