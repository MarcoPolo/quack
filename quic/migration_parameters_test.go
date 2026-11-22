package quic

import (
	"crypto/rand"
	"testing"
)

func TestPeerDisableActiveMigrationTransportParameter(t *testing.T) {
	for _, tc := range []struct {
		name     string
		param    []byte
		disabled bool
		want     error
	}{
		{name: "absent"},
		{name: "empty", param: []byte{12, 0}, disabled: true},
		{name: "nonempty", param: []byte{12, 1, 0xff}, want: errTransportParameter},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var c Conn
			c.path.random = rand.Reader
			if err := c.peerParameters(append([]byte{0, 0, 15, 0}, tc.param...)); err != tc.want {
				t.Fatalf("peerParameters: %v, want %v", err, tc.want)
			}
			if got := c.PeerDisableActiveMigration(); got != tc.disabled {
				t.Fatalf("PeerDisableActiveMigration = %t, want %t", got, tc.disabled)
			}
		})
	}
}

func TestPeerPreferredAddressTransportParameter(t *testing.T) {
	for _, tc := range []struct {
		name                   string
		size                   int
		cidLen                 byte
		zeroInitialCID, server bool
		want                   error
	}{
		{name: "valid", size: 49, cidLen: 8},
		{name: "maximum CID", size: 61, cidLen: 20},
		{name: "truncated fixed fields", size: 4, want: errTransportParameter},
		{name: "truncated token", size: 48, cidLen: 8, want: errTransportParameter},
		{name: "trailing byte", size: 50, cidLen: 8, want: errTransportParameter},
		{name: "zero preferred CID", size: 41, want: errTransportParameter},
		{name: "oversized preferred CID", size: 62, cidLen: 21, want: errTransportParameter},
		{name: "zero initial CID", size: 49, cidLen: 8, zeroInitialCID: true, want: errTransportParameter},
		{name: "received by server", size: 49, cidLen: 8, server: true, want: errTransportParameter},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := Conn{server: tc.server}
			c.path.random = rand.Reader
			if !tc.zeroInitialCID {
				c.setInitialPeerCID([]byte("initial!"))
			}
			initial := c.peerCIDs.initial
			params := append([]byte{15, initial.length}, initial.id[:initial.length]...)
			if !tc.server {
				params = append(params, 0, 0) // Original destination CID.
			}
			addr := make([]byte, tc.size)
			if len(addr) > 24 {
				addr[24] = tc.cidLen
			}
			params = append(params, 13, byte(len(addr)))
			if err := c.peerParameters(append(params, addr...)); err != tc.want {
				t.Fatalf("peerParameters: %v, want %v", err, tc.want)
			}
		})
	}
}

func TestServerOmitsPreferredAddress(t *testing.T) {
	for _, cidLen := range []int{0, 8} {
		c := Conn{server: true, localLen: cidLen}
		r := reader{b: c.parameters()}
		for len(r.b) != 0 && !r.bad {
			id := r.v()
			r.take(r.v())
			if id == 13 {
				t.Fatalf("server with CID length %d sent preferred_address", cidLen)
			}
		}
		if r.bad {
			t.Fatal("malformed server transport parameters")
		}
	}
}
