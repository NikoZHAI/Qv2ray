package tun

import (
	"context"
	"encoding/json"
	"net"
	"testing"
	"time"
)

func TestControlProtocolRequiresOwnerAndMatchingHandover(t *testing.T) {
	const owner = 501
	platform := &recordedPlatform{}
	session := NewSession(platform, &recordedStore{platform: platform})
	request := func(uid uint32, message Request) Response {
		t.Helper()
		client, service := net.Pipe()
		defer client.Close()
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		go session.Serve(ctx, service, uid, owner)
		if err := client.SetDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		if err := json.NewEncoder(client).Encode(message); err != nil {
			t.Fatal(err)
		}
		var reply Response
		if err := json.NewDecoder(client).Decode(&reply); err != nil {
			t.Fatal(err)
		}
		return reply
	}

	prepare := Request{Version: 1, Action: "prepare-enable", Selection: testSelection, Profile: json.RawMessage(testProfile)}
	if reply := request(owner, prepare); reply.Error == "" || reply.Status.State != Disabled {
		t.Fatalf("expected the old protocol to be rejected: %+v", reply)
	}
	prepare.Version = protocolVersion
	if reply := request(0, prepare); reply.Error == "" || reply.Status.State != Disabled {
		t.Fatalf("root should not select a node for the owner: %+v", reply)
	}
	pending := request(owner, prepare)
	if pending.Error != "" || pending.Status.State != AwaitingHandover || pending.Status.OperationID == "" {
		t.Fatalf("expected a pending handover: %+v", pending)
	}

	confirm := Request{Version: protocolVersion, Action: "confirm-enable", Selection: testSelection, OperationID: "stale"}
	if reply := request(owner, confirm); reply.Error == "" || reply.Status.State != AwaitingHandover {
		t.Fatalf("expected stale confirmation to be rejected: %+v", reply)
	}
	confirm.OperationID = pending.Status.OperationID
	if reply := request(owner, confirm); reply.Error != "" || reply.Status.State != Connected || reply.Status.OperationID != "" {
		t.Fatalf("expected the exact handover to complete: %+v", reply)
	}
}
