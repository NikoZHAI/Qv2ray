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
	protocolVersion = 2
	maxRequestBytes = 64 * 1024
)

var SocketPath = "/var/run/qv2ray-tun/control.sock"
var BuildID = "development"

type Request struct {
	SessionID   string          `json:"sessionId,omitempty"`
	AfterSample uint64          `json:"afterSample,omitempty"`
	Stream      string          `json:"stream,omitempty"`
	After       uint64          `json:"after,omitempty"`
	Version     int             `json:"version"`
	Action      string          `json:"action"`
	Selection   Selection       `json:"selection,omitempty"`
	Profile     json.RawMessage `json:"profile,omitempty"`
	OperationID string          `json:"operationId,omitempty"`
}

type Response struct {
	Monitor   *Monitor `json:"monitor,omitempty"`
	Build     string   `json:"build,omitempty"`
	Readiness string   `json:"readiness,omitempty"`
	Version   int      `json:"version"`
	Status    Status   `json:"status"`
	Error     string   `json:"error,omitempty"`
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
	detail := ""
	if s.installationCheck != nil && request.Action == "status" {
		detail = s.installationCheck()
	}
	reply := Response{Build: BuildID, Readiness: detail, Version: protocolVersion, Status: s.Status(), Error: actionError}
	if actionError == "" && request.Action == "status" && peerUID == ownerUID {
		status, monitor := s.snapshot(request)
		reply.Status = status
		reply.Monitor = &monitor
	}
	_ = json.NewEncoder(conn).Encode(reply)
}

func (s *Session) executeRequest(ctx context.Context, request Request, owner bool) string {
	switch request.Action {
	case "status":
		return ""
	case "prepare-enable", "confirm-enable", "enable", "retry":
		if !owner {
			return "Only the installed owner can select a TUN node."
		}
		if len(request.Selection.Connection) > 256 || len(request.Selection.Group) > 256 {
			return "The connection identifier is too long."
		}
		if request.Selection.Connection == "" || request.Selection.Group == "" {
			return "Select a connection before enabling TUN."
		}
		var err error
		switch request.Action {
		case "prepare-enable":
			err = s.PrepareEnable(ctx, request.Selection, request.Profile)
		case "confirm-enable":
			err = s.ConfirmEnable(ctx, request.Selection, request.OperationID)
		case "retry":
			err = s.Retry(ctx, request.Selection)
		case "enable":
			err = s.Enable(ctx, request.Selection, request.Profile)
		}
		if err != nil {
			if status := s.Status(); status.State == Unverified || status.State == Offline {
				return operationFailure(status, "Could not enable TUN.")
			}
			return err.Error()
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
