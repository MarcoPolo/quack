package quic_test

import (
	"testing"

	"origin.cursor.com/marcopolo/m-quic/internal/sim"
	"origin.cursor.com/marcopolo/m-quic/internal/testutil"
)

func TestTransfer(t *testing.T) {
	client, server, err := testutil.TLS()
	if err != nil {
		t.Fatal(err)
	}
	data := testutil.Payload()
	for _, name := range []string{"no_loss", "lost_initial_and_stream"} {
		t.Run(name, func(t *testing.T) {
			p, err := sim.New(client, server, [2]sim.Observer{})
			if err != nil {
				t.Fatal(err)
			}
			defer p.Close()
			if name != "no_loss" {
				dropped := false
				p.Drop = func(from int, b []byte) bool {
					if from == 0 && !dropped {
						dropped = true
						return true
					}
					return false
				}
			}
			if err := p.Handshake(); err != nil {
				t.Fatal(err)
			}
			if name != "no_loss" {
				dropped := false
				p.Drop = func(from int, b []byte) bool {
					if from == 1 && !dropped {
						dropped = true
						return true
					}
					return false
				}
			}
			if err := p.Download(data, make([]byte, len(data))); err != nil {
				t.Fatal(err)
			}
		})
	}
}
