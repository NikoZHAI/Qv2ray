package tun

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net"
	"time"
)

const (
	SocketPath      = "/var/run/qv2ray-tun/control.sock"
	protocolVersion = 1
	maxRequestBytes = 64 * 1024
)

type Request struct {
	Version   int             `json:"version"`
	Action    string          `json:"action"`
	Selection Selection       `json:"selection,omitempty"`
	Profile   json.RawMessage `json:"profile,omitempty"`
}

type Response struct {
	Version int    `json:"version"`
	Status  Status `json:"status"`
	Error   string `json:"error,omitempty"`
}

// Serve handles one newline-delimited request per connection. A Darwin
// listener passes the authenticated peer UID from getpeereid, never the JSON.
func (s *Session) Serve(service context.Context, conn net.Conn, peerUID, ownerUID uint32) {
	defer conn.Close()
	if peerUID != 0 && peerUID != ownerUID {
		return
	}
	stop := context.AfterFunc(service, func() { _ = conn.Close() })
	defer stop()
	if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		return
	}
	line, err := bufio.NewReaderSize(io.LimitReader(conn, maxRequestBytes), maxRequestBytes).ReadSlice('\n')
	if err != nil {
		return
	}
	var request Request
	var actionError string
	if err := decodeStrict(line, &request); err != nil || request.Version != protocolVersion {
		actionError = "Unsupported TUN control request."
	} else {
		ctx, cancel := context.WithTimeout(service, 25*time.Second)
		defer cancel()
		actionError = s.executeRequest(ctx, request, peerUID == ownerUID)
	}
	if err := conn.SetWriteDeadline(time.Now().Add(2 * time.Second)); err != nil {
		return
	}
	_ = json.NewEncoder(conn).Encode(Response{Version: protocolVersion, Status: s.Status(), Error: actionError})
}

func (s *Session) executeRequest(ctx context.Context, request Request, owner bool) string {
	switch request.Action {
	case "status":
		return ""
	case "validate", "enable":
		if !owner {
			return "Only the installed owner can select a TUN node."
		}
		if len(request.Selection.Connection) > 256 || len(request.Selection.Group) > 256 {
			return "The connection identifier is too long."
		}
		if request.Selection.Connection == "" || request.Selection.Group == "" {
			return "Select a connection before enabling TUN."
		}
		if request.Action == "validate" {
			if err := s.Preflight(ctx, request.Profile); err != nil {
				return err.Error()
			}
			return ""
		}
		if _, err := ParseProfile(request.Profile); err != nil {
			return err.Error()
		}
		if err := s.Enable(ctx, request.Selection, request.Profile); err != nil {
			return operationFailure(s.Status(), "Could not enable TUN.")
		}
	case "disable":
		if err := s.Disable(ctx); err != nil {
			return operationFailure(s.Status(), "Could not disable TUN.")
		}
	default:
		return "Unsupported TUN control action."
	}
	return ""
}

func operationFailure(status Status, fallback string) string {
	if status.Message != "" {
		return status.Message
	}
	return fallback
}
