// Package sim drives two cores without sockets for tests and measurements.
package sim

import (
	"bytes"
	"crypto/tls"
	"errors"
	"math/rand"
	"testing/fstest"

	"origin.cursor.com/marcopolo/m-quic/hq"
	"origin.cursor.com/marcopolo/m-quic/quic"
)

type Observer interface {
	Begin()
	End()
}

type Pair struct {
	Client, Server *quic.Conn
	Observe        [2]Observer
	Drop           func(from int, data []byte) bool
	serverConfig   quic.Config
	now            quic.Time
	packets        [32]quic.Datagram
	buf            [32][quic.DatagramSize]byte
}

func New(clientTLS, serverTLS *tls.Config, obs [2]Observer) (*Pair, error) {
	p := &Pair{
		Observe:      obs,
		serverConfig: quic.Config{TLS: serverTLS, Random: rand.New(rand.NewSource(2))},
	}
	cfg := quic.Config{TLS: clientTLS, Random: rand.New(rand.NewSource(1))}
	p.begin(0)
	c, err := quic.NewClient(cfg)
	p.end(0)
	p.Client = c
	if err != nil {
		return nil, err
	}
	return p, nil
}
func (p *Pair) begin(i int) {
	if o := p.Observe[i]; o != nil {
		o.Begin()
	}
}
func (p *Pair) end(i int) {
	if o := p.Observe[i]; o != nil {
		o.End()
	}
}
func (p *Pair) Close() {
	p.Client.Close()
	if p.Server != nil {
		p.Server.Close()
	}
}

func (p *Pair) exchange() (bool, error) {
	seen := false
	for from := 0; from < 2; from++ {
		src, dst := p.Client, p.Server
		if from == 1 {
			src, dst = p.Server, p.Client
		}
		if src == nil {
			continue
		}
		for j := range p.packets {
			p.packets[j].Data = p.buf[j][:0]
		}
		p.begin(from)
		src.HandleTimeout(p.now)
		n := src.Send(p.now, p.packets[:])
		err := src.Err()
		p.end(from)
		if err != nil {
			return false, err
		}
		if n == 0 {
			continue
		}
		seen = true
		if p.Drop != nil {
			kept := 0
			for _, d := range p.packets[:n] {
				if !p.Drop(from, d.Data) {
					p.packets[kept] = d
					kept++
				}
			}
			n = kept
		}
		if n == 0 {
			continue
		}
		p.begin(1 - from)
		if dst == nil {
			dst, err = quic.NewServer(p.serverConfig, p.packets[0].Data)
			p.Server = dst
		}
		if err == nil {
			err = dst.Receive(p.now, p.packets[:n])
		}
		p.end(1 - from)
		if err != nil {
			return false, err
		}
	}
	return seen, nil
}
func (p *Pair) step() error {
	seen, err := p.exchange()
	if err != nil {
		return err
	}
	if seen {
		p.now += 100000
		return nil
	}
	p.begin(0)
	deadline := p.Client.NextTimeout()
	p.end(0)
	if p.Server != nil {
		p.begin(1)
		deadline = min(deadline, p.Server.NextTimeout())
		p.end(1)
	}
	if deadline == quic.Never {
		return errors.New("simulation stalled")
	}
	p.now = max(p.now+1, deadline)
	return nil
}
func (p *Pair) Handshake() error {
	for i := 0; i < 1000; i++ {
		if err := p.step(); err != nil {
			return err
		}
		if p.Client.Confirmed() && p.Server.Confirmed() && !p.Client.Pending() && !p.Server.Pending() {
			return nil
		}
	}
	return errors.New("simulation handshake did not converge")
}
func (p *Pair) Download(payload, dst []byte) error {
	if len(dst) != len(payload) {
		return errors.New("wrong-sized destination")
	}
	id, err := hq.Request(p.Client, "/file")
	if err != nil {
		return err
	}
	r := hq.Responder{Files: fstest.MapFS{"file": &fstest.MapFile{Data: payload}}}
	defer r.Close()
	n := 0
	finished := false
	for i := 0; i < 10000; i++ {
		if err := p.step(); err != nil {
			return err
		}
		if err := r.Step(p.Server); err != nil {
			return err
		}
		read, fin := p.Client.Read(id, dst[n:])
		n += read
		finished = finished || fin
		if finished && !p.Client.Pending() && !p.Server.Pending() {
			if n != len(payload) || !bytes.Equal(payload, dst) {
				return errors.New("wrong response bytes")
			}
			return nil
		}
	}
	return errors.New("simulation transfer did not converge")
}
