package tun

import (
	"net"
	"testing"
	"time"
)

func TestDarwinCounterReadback(t *testing.T) {
	iface, err := net.InterfaceByName("lo0")
	if err != nil {
		t.Fatal(err)
	}
	up, down, err := interfaceBytes(iface.Index)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(time.Second))
	data := make([]byte, 2048)
	if _, err := conn.WriteToUDP(data, conn.LocalAddr().(*net.UDPAddr)); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Read(data); err != nil {
		t.Fatal(err)
	}
	sent, received, err := interfaceBytes(iface.Index)
	if err != nil || sent < up+2048 || received < down+2048 {
		t.Fatalf("counters did not record loopback bytes: %d/%d -> %d/%d: %v", up, down, sent, received, err)
	}
	if _, _, err := interfaceBytes(0); err == nil {
		t.Fatal("unbound sample")
	}
}
