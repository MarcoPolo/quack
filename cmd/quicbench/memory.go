package main

import (
	"bytes"
	"crypto/tls"
	"encoding/gob"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"os"

	"origin.cursor.com/marcopolo/m-quic/quic"
)

const batchSize = 32
const memoryIPMTU = 1500
const memoryUDPBudget = memoryIPMTU - 48 // IPv6 plus UDP
const benchRequest = "GET /file\r\n"

type step struct {
	Now     quic.Time
	In, Out []quic.Datagram
}

type transcript [2][]step // handshake, download

// Crypto key generation may consume a nondeterministic one-byte probe.
type replayRandom struct{ io.Reader }

func (r replayRandom) Read(p []byte) (int, error) {
	if len(p) == 1 {
		p[0] = 0
		return 1, nil
	}
	return r.Reader.Read(p)
}

type memorySide struct {
	cfg                 quic.Config
	conn                *quic.Conn
	server              bool
	payload             []byte
	request             [len(benchRequest)]byte
	requestBytes        int
	responded           bool
	dst                 []byte
	read                int
	id                  uint64
	requested, finished bool
}

func newMemorySide(t *tls.Config, server bool, payload []byte) *memorySide {
	seed := int64(1)
	if server {
		seed = 2
	}
	return &memorySide{
		cfg:    quic.Config{TLS: t, Random: replayRandom{rand.New(rand.NewSource(seed))}, PathUDPPayloadLimit: memoryUDPBudget},
		server: server, dst: make([]byte, len(payload)),
		payload: payload,
	}
}

func (s *memorySide) run(phase int, st step, out []quic.Datagram) (int, error) {
	var err error
	if s.conn == nil {
		if s.server {
			if len(st.In) == 0 {
				return 0, nil
			}
			s.conn, err = quic.NewServer(s.cfg, st.In[0].Data)
		} else {
			s.conn, err = quic.NewClient(s.cfg)
		}
		if err != nil {
			return 0, err
		}
	}
	c := s.conn
	if len(st.In) != 0 {
		if err := c.Receive(st.Now, st.In); err != nil {
			return 0, err
		}
	}
	if phase == 1 {
		switch {
		case s.server:
			if !s.responded {
				n, fin := c.Read(0, s.request[s.requestBytes:])
				s.requestBytes += n
				if fin {
					if !bytes.Equal(s.request[:s.requestBytes], []byte(benchRequest)) {
						return 0, errors.New("invalid reference request")
					}
					if _, err := c.Write(0, s.payload, true); err != nil {
						return 0, err
					}
					s.responded = true
				}
			}
		case !s.requested:
			s.id, err = c.OpenStream()
			if err != nil {
				return 0, err
			}
			if _, err := c.Write(s.id, []byte(benchRequest), true); err != nil {
				return 0, err
			}
			s.requested = true
		default:
			n, fin := c.Read(s.id, s.dst[s.read:])
			s.read += n
			s.finished = s.finished || fin
		}
	}
	c.HandleTimeout(st.Now)
	return c.Send(st.Now, out), c.Err()
}

type packetBatch struct {
	data    [batchSize][quic.DatagramSize]byte
	packets [batchSize]quic.Datagram
}

func (b *packetBatch) prepare() []quic.Datagram {
	for i := range b.packets {
		b.packets[i].Data = b.data[i][:0]
	}
	return b.packets[:]
}

func record(client, server *tls.Config, payload []byte, plpmtu *[2]int) ([2]transcript, error) {
	var traces [2]transcript
	sides := [2]*memorySide{newMemorySide(client, false, payload), newMemorySide(server, true, payload)}
	defer func() {
		for _, side := range sides {
			if side.conn != nil {
				side.conn.Close()
			}
		}
	}()
	var batch packetBatch
	var now quic.Time
	var incoming []quic.Datagram
	for phase := range 2 {
		done := false
		for round := 0; round < 10000 && !done; round++ {
			progress := false
			for i, side := range sides {
				st := step{Now: now, In: incoming}
				n, err := side.run(phase, st, batch.prepare())
				if err != nil {
					return traces, err
				}
				st.Out = make([]quic.Datagram, n)
				for j := range st.Out {
					if len(batch.packets[j].Data) > memoryUDPBudget {
						return traces, errors.New("datagram exceeded simulated path MTU")
					}
					st.Out[j].Data = bytes.Clone(batch.packets[j].Data)
				}
				traces[i][phase] = append(traces[i][phase], st)
				incoming = st.Out
				progress = progress || n != 0
			}
			c, s := sides[0].conn, sides[1].conn
			if s != nil {
				if phase == 0 {
					done = c.Confirmed() && s.Confirmed()
				} else {
					done = sides[0].finished && len(incoming) == 0 && !c.Pending() && !s.Pending()
				}
			}
			now += 100000
			if !progress && !done && s != nil {
				deadline := min(c.NextTimeout(), s.NextTimeout())
				if deadline == quic.Never {
					return traces, errors.New("reference trace stalled")
				}
				now = max(now, deadline)
			}
		}
		if !done {
			return traces, fmt.Errorf("reference phase %d did not converge", phase)
		}
	}
	if !bytes.Equal(sides[0].dst, payload) || sides[0].read != len(payload) {
		return traces, errors.New("reference response differs from fixture")
	}
	for i, side := range sides {
		plpmtu[i] = side.conn.PLPMTU()
	}
	return traces, nil
}

func replay(path string, t *tls.Config, server bool, payload []byte, meter *meter) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	var trace transcript
	err = gob.NewDecoder(file).Decode(&trace)
	file.Close()
	if err != nil {
		return err
	}
	side := newMemorySide(t, server, payload)
	defer func() {
		if side.conn != nil {
			side.conn.Close()
		}
	}()
	for phase, steps := range trace {
		batches := make([]packetBatch, len(steps))
		counts := make([]int, len(steps))
		for i := range batches {
			batches[i].prepare()
		}
		meter.begin()
		for i, st := range steps {
			counts[i], err = side.run(phase, st, batches[i].packets[:])
			if err != nil {
				return err
			}
		}
		meter.end()
		for i, st := range steps {
			if counts[i] != len(st.Out) {
				return fmt.Errorf("phase %d step %d: got %d datagrams, want %d", phase, i, counts[i], len(st.Out))
			}
			for j, want := range st.Out {
				if !bytes.Equal(want.Data, batches[i].packets[j].Data) {
					return fmt.Errorf("phase %d step %d datagram %d differs from reference", phase, i, j)
				}
			}
		}
	}
	if !server && (side.read != len(payload) || !bytes.Equal(side.dst, payload)) {
		return errors.New("replay response differs from fixture")
	}
	return nil
}
