package ipc

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

type AdminClient struct {
	Path string
}

func (c AdminClient) Do(ctx context.Context, req AdminRequest) (AdminResponse, error) {
	if c.Path == "" {
		return AdminResponse{}, fmt.Errorf("ipc: empty admin socket path")
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", c.Path)
	if err != nil {
		return AdminResponse{}, fmt.Errorf("ipc: dial admin socket: %w", err)
	}
	defer conn.Close()
	deadline := time.Now().Add(10 * time.Second)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetDeadline(deadline)

	if err := json.NewEncoder(conn).Encode(req); err != nil {
		return AdminResponse{}, fmt.Errorf("ipc: send request: %w", err)
	}
	var resp AdminResponse
	dec := json.NewDecoder(io.LimitReader(conn, 1<<20))
	if err := dec.Decode(&resp); err != nil {
		return AdminResponse{}, fmt.Errorf("ipc: read response: %w", err)
	}
	return resp, nil
}

// PAMReply is the daemon's answer to a PAM CHECK.
type PAMReply struct {
	Allowed          bool
	RemainingSeconds int64
	Message          string
}

// PAMClient talks to the PAM socket. It exists for diagnostics (`pcd
// -check-daemon`) and for the installer, which refuses to enable a fail-closed
// hook unless the daemon answers. The PAM module itself uses the C client.
//
// The daemon only accepts uid 0, so callers must run as root.
type PAMClient struct {
	Path string
}

func (c PAMClient) Check(ctx context.Context, username string) (PAMReply, error) {
	if c.Path == "" {
		return PAMReply{}, fmt.Errorf("ipc: empty PAM socket path")
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", c.Path)
	if err != nil {
		return PAMReply{}, fmt.Errorf("ipc: dial PAM socket: %w", err)
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	if _, err := fmt.Fprintf(conn, "CHECK %s\n", username); err != nil {
		return PAMReply{}, fmt.Errorf("ipc: send PAM check: %w", err)
	}
	line, err := bufio.NewReader(io.LimitReader(conn, 2048)).ReadString('\n')
	if err != nil {
		return PAMReply{}, fmt.Errorf("ipc: read PAM reply: %w", err)
	}
	return parsePAMReply(line)
}

func parsePAMReply(line string) (PAMReply, error) {
	fields := strings.SplitN(strings.TrimRight(line, "\r\n"), " ", 3)
	switch {
	case len(fields) >= 1 && fields[0] == "ALLOW" && len(fields) >= 2:
		remaining, err := strconv.ParseInt(fields[1], 10, 64)
		if err != nil {
			return PAMReply{}, fmt.Errorf("ipc: malformed ALLOW reply %q", line)
		}
		reply := PAMReply{Allowed: true, RemainingSeconds: remaining}
		if len(fields) == 3 {
			reply.Message = fields[2]
		}
		return reply, nil
	case len(fields) >= 1 && fields[0] == "DENY":
		reply := PAMReply{Allowed: false}
		if len(fields) >= 2 {
			reply.Message = strings.Join(fields[1:], " ")
		}
		return reply, nil
	default:
		return PAMReply{}, fmt.Errorf("ipc: unexpected PAM reply %q", line)
	}
}
