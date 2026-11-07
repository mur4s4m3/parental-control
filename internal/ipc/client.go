package ipc

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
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
