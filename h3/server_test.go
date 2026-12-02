package h3

import (
	"bytes"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"testing"
)

func TestHandlerHead(t *testing.T) {
	client, server, exchange := newSessionPair(t, 0, 0)
	cl := Client{Authority: "localhost"}
	peer := netip.MustParseAddrPort("127.0.0.1:12345")
	responder := Responder{RemoteAddr: peer, Handler: func(req Request) Reply {
		if req != (Request{Method: "HEAD", Path: "/", Authority: cl.Authority, RemoteAddr: peer}) {
			t.Errorf("unexpected request: %+v", req)
		}
		return Reply{Status: 200, Header: http.Header{"Content-Type": {"text/html"}}, Body: io.NopCloser(strings.NewReader("body"))}
	}}
	defer responder.Close()
	step := func() {
		t.Helper()
		exchange()
		if err := cl.Step(client); err != nil {
			t.Fatal(err)
		}
		if err := responder.Step(server); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; !client.Ready() && i < 100; i++ {
		step()
	}
	id, err := cl.request(client, "/", "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	var wire bytes.Buffer
	var buf [128]byte
	for range 100 {
		step()
		n, fin := client.Read(id, buf[:])
		wire.Write(buf[:n])
		if fin {
			want := appendFrame(nil, headersFrame, encodeFields(nil, field{":status", "200"}, field{"content-type", "text/html"}))
			if !bytes.Equal(wire.Bytes(), want) {
				t.Fatalf("HEAD response %x, want only HEADERS %x", wire.Bytes(), want)
			}
			return
		}
	}
	t.Fatal("HEAD response did not finish")
}
