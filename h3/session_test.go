package h3

import (
	"bytes"
	"crypto/rand"
	"testing"
	"testing/fstest"

	"origin.cursor.com/marcopolo/m-quic/internal/testutil"
	"origin.cursor.com/marcopolo/m-quic/quic"
)

func newSessionPair(t *testing.T, clientLimit, serverLimit uint64) (client, server *quic.Conn, exchange func()) {
	t.Helper()
	ct, st, err := testutil.TLS()
	if err != nil {
		t.Fatal(err)
	}
	ct.NextProtos, st.NextProtos = []string{ALPN}, []string{ALPN, "hq-interop"}
	client, err = quic.NewClient(quic.Config{TLS: ct, Random: rand.Reader, MaxDatagramFrameSize: clientLimit})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	var now quic.Time
	var wire [32][quic.MaxDatagramSize]byte
	var datagrams [32]quic.Datagram
	send := func(from *quic.Conn) []quic.Datagram {
		for i := range datagrams {
			datagrams[i].Data = wire[i][:0]
		}
		from.HandleTimeout(now)
		return datagrams[:from.Send(now, datagrams[:])]
	}
	initial := send(client)
	if len(initial) == 0 {
		t.Fatal("missing Initial")
	}
	server, err = quic.NewServer(quic.Config{TLS: st, Random: rand.Reader, MaxDatagramFrameSize: serverLimit}, initial[0].Data)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
	if err := server.Receive(now, initial); err != nil {
		t.Fatal(err)
	}
	exchange = func() {
		t.Helper()
		now += 1e6
		if err := client.Receive(now, send(server)); err != nil {
			t.Fatal(err)
		}
		if err := server.Receive(now, send(client)); err != nil {
			t.Fatal(err)
		}
	}
	return client, server, exchange
}

func TestSession(t *testing.T) {
	client, server, exchange := newSessionPair(t, 65535, 65535)
	var err error
	payload := bytes.Repeat([]byte("body"), 100000)
	cl := Client{Authority: "localhost"}
	responder := Responder{Files: fstest.MapFS{"file": {Data: payload}, "empty": {}}}
	defer responder.Close()
	for range 100 {
		exchange()
		if err := cl.Step(client); err != nil {
			t.Fatal(err)
		}
		if err := responder.Step(server); err != nil {
			t.Fatal(err)
		}
		if cl.session.settings && responder.session.settings && cl.session.peerCritical == [3]bool{true, true, true} &&
			responder.session.peerCritical == [3]bool{true, true, true} {
			break
		}
	}
	if !cl.session.settings || !responder.session.settings || cl.session.peerCritical != [3]bool{true, true, true} ||
		responder.session.peerCritical != [3]bool{true, true, true} {
		t.Fatal("missing critical streams or settings")
	}
	if _, err := client.Write(cl.session.local[criticalIndex(encoderStream)], []byte{0x20}, false); err != nil {
		t.Fatal(err)
	}

	for _, paths := range [][]string{{"/file"}, {"/file", "/empty", "/missing"}} {
		ids := make([]uint64, len(paths))
		for i, p := range paths {
			ids[i], err = cl.Request(client, p)
			if err != nil {
				t.Fatal(err)
			}
		}
		responses := make([]Response, len(paths))
		bodies := make([]bytes.Buffer, len(paths))
		done := make([]bool, len(paths))
		var buf [1021]byte
		left := len(paths)
		for i := 0; i < 3000 && left > 0; i++ {
			exchange()
			if err := cl.Step(client); err != nil {
				t.Fatal(err)
			}
			if err := responder.Step(server); err != nil {
				t.Fatal(err)
			}
			for j, id := range ids {
				if done[j] {
					continue
				}
				done[j], err = responses[j].Read(client, id, buf[:], &bodies[j])
				if err != nil {
					t.Fatal(err)
				}
				if done[j] {
					left--
				}
			}
		}
		if left != 0 {
			t.Fatalf("%d responses incomplete", left)
		}
		for i, p := range paths {
			status := 200
			var body []byte
			switch p {
			case "/file":
				body = payload
			case "/missing":
				status = 404
			}
			if responses[i].Status() != status || !bytes.Equal(bodies[i].Bytes(), body) {
				t.Fatalf("GET %s returned status %d and %d bytes", p, responses[i].Status(), bodies[i].Len())
			}
		}
	}
	if queued, err := responder.StartClose(server); !queued || err != nil {
		t.Fatalf("GOAWAY: %v, %v", queued, err)
	}
	for i := 0; i < 100 && !cl.session.goaway; i++ {
		exchange()
		if err := cl.Step(client); err != nil {
			t.Fatal(err)
		}
	}
	if !cl.session.goaway || cl.session.goawayID != 16 {
		t.Fatalf("GOAWAY: %v, %d", cl.session.goaway, cl.session.goawayID)
	}
}

func TestControlRules(t *testing.T) {
	settings := appendFrame(nil, settingsFrame, []byte{1, 0, 7, 0})
	for _, tc := range []struct {
		name   string
		frames []byte
		want   error
	}{
		{"unknown first", appendFrame(nil, 0x21, nil), missingSettings},
		{"duplicate settings", append(append([]byte(nil), settings...), settings...), frameUnexpected},
		{"data", appendFrame(append([]byte(nil), settings...), dataFrame, nil), frameUnexpected},
		{"reserved", appendFrame(append([]byte(nil), settings...), 9, nil), frameUnexpected},
		{"unknown", appendFrame(append([]byte(nil), settings...), 0x21, nil), nil},
		{"priority update request", appendFrame(append([]byte(nil), settings...), 0xf0700, []byte{0}), nil},
		{"priority update push", appendFrame(append([]byte(nil), settings...), 0xf0701, nil), nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var s session
			if err := s.readUni(new(incomingUni), append([]byte{controlStream}, tc.frames...), false); err != tc.want {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
	var s session
	if err := s.readUni(new(incomingUni), append([]byte{controlStream}, settings...), false); err != nil {
		t.Fatal(err)
	}
	if err := s.readUni(new(incomingUni), []byte{controlStream}, false); err != streamCreationError {
		t.Fatal(err)
	}
	for _, typ := range []byte{controlStream, encoderStream, decoderStream} {
		var s session
		if err := s.readUni(new(incomingUni), []byte{typ}, true); err != closedCriticalStream {
			t.Fatal(err)
		}
	}
	var m message
	if err := m.feed(settings, false, nil); err != frameUnexpected {
		t.Fatal(err)
	}
}

func TestEncoderRules(t *testing.T) {
	for _, tc := range []struct {
		name  string
		reads [][]byte
		fin   bool
		want  error
	}{
		{"empty", [][]byte{{encoderStream}}, false, nil},
		{"zero", [][]byte{{encoderStream, 0x20}}, false, nil},
		{"split stream type", [][]byte{{encoderStream}, {0x20}}, false, nil},
		{"repeated zero", [][]byte{{encoderStream, 0x20, 0x20}}, false, nil},
		{"capacity one", [][]byte{{encoderStream, 0x21}}, false, qpackEncoderStreamError},
		{"split positive capacity", [][]byte{{encoderStream, 0x3f}, {0x80}, {0x01}}, false, qpackEncoderStreamError},
		{"unterminated capacity", [][]byte{{encoderStream, 0x3f}, bytes.Repeat([]byte{0x80}, 9)}, false, qpackEncoderStreamError},
		{"insert with name reference", [][]byte{{encoderStream, 0x80}}, false, qpackEncoderStreamError},
		{"insert with literal name", [][]byte{{encoderStream, 0x40}}, false, qpackEncoderStreamError},
		{"duplicate", [][]byte{{encoderStream, 0x00}}, false, qpackEncoderStreamError},
		{"fin with partial capacity", [][]byte{{encoderStream, 0x3f}, nil}, true, closedCriticalStream},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var s session
			var u incomingUni
			for i, b := range tc.reads {
				last := i == len(tc.reads)-1
				var want error
				if last {
					want = tc.want
				}
				if err := s.readUni(&u, b, last && tc.fin); err != want {
					t.Fatalf("read %d: got %v, want %v", i, err, want)
				}
			}
		})
	}
}
