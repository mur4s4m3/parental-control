package sdnotify

import (
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func resetForTest() {
	mu.Lock()
	defer mu.Unlock()
	if conn != nil {
		conn.Close()
		conn = nil
	}
	addr = ""
	failed = false
}

func TestNotifyNoSocket(t *testing.T) {
	resetForTest()
	t.Cleanup(resetForTest)
	os.Unsetenv("NOTIFY_SOCKET")
	// Must not panic.
	Ready()
	Watchdog()
	Stopping()
}

func TestNotifySendsDatagram(t *testing.T) {
	resetForTest()
	t.Cleanup(resetForTest)

	dir := t.TempDir()
	path := filepath.Join(dir, "notify.sock")
	ua := &net.UnixAddr{Name: path, Net: "unixgram"}
	ln, err := net.ListenUnixgram("unixgram", ua)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	os.Setenv("NOTIFY_SOCKET", path)
	t.Cleanup(func() { os.Unsetenv("NOTIFY_SOCKET") })

	Ready()
	_ = ln.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 256)
	n, err := ln.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(buf[:n]); got != "READY=1" {
		t.Fatalf("got %q", got)
	}
}
