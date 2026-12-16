package eml

import (
	"net"
	"testing"
)

func TestOriginIPSkipsNonPublic(t *testing.T) {
	m := &Message{Received: []ReceivedHop{
		{IP: net.ParseIP("192.0.2.10")}, // newest hop
		{IP: net.ParseIP("10.0.0.5")},
		{IP: net.ParseIP("fe80::1")},
		{IP: net.ParseIP("127.0.0.1")},
	}}
	if got := m.OriginIP(); !got.Equal(net.ParseIP("192.0.2.10")) {
		t.Fatalf("OriginIP = %v, want 192.0.2.10", got)
	}
}
