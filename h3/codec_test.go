package h3

import (
	"bytes"
	"encoding/hex"
	"reflect"
	"testing"

	"golang.org/x/net/http2/hpack"
)

func TestQPACK(t *testing.T) {
	fields := []field{{":method", "GET"}, {":scheme", "https"}, {":path", "/"}, {":status", "200"}, {":authority", "example.com"}, {"x-test", "value"}}
	wire := encodeFields(nil, fields...)
	if !bytes.Equal(wire[:6], []byte{0, 0, 0xd1, 0xd7, 0xc1, 0xd9}) {
		t.Fatalf("static indexes: %x", wire)
	}
	for _, fields := range [][]field{fields, staticTable[:]} {
		got, err := decodeFields(encodeFields(nil, fields...))
		if err != nil || !reflect.DeepEqual(got, fields) {
			t.Fatalf("round trip: %v, %v", got, err)
		}
	}
	// RFC 7541 Appendix C.4.1 uses this Huffman encoding of www.example.com.
	value, _ := hex.DecodeString("f1e3c2e5f23a6ba0ab90f4ff")
	name := hpack.AppendHuffmanString(nil, "x-name")
	// Append a literal with a Huffman-coded name and an empty value.
	huffman := append([]byte{0, 0, 0x50, 0x8c}, value...)
	huffman = appendInt(huffman, 0x28, 3, uint64(len(name)))
	huffman = append(huffman, name...)
	huffman = append(huffman, 0)
	got, err := decodeFields(huffman)
	if err != nil || !reflect.DeepEqual(got, []field{{":authority", "www.example.com"}, {"x-name", ""}}) {
		t.Fatalf("Huffman: %v, %v", got, err)
	}
	for _, wire := range [][]byte{{1, 0}, {0, 1}, {0, 128}, {0, 0, 0x80}, {0, 0, 0x40}, {0, 0, 0x10}, {0, 0, 0}, {0, 0, 0xff, 36}, {0, 0, 0x50, 0x81, 0xff}, {0, 0, 0xff, 0x80}} {
		if _, err := decodeFields(wire); ErrorCode(err) != 0x200 {
			t.Fatalf("%x decoded with %v", wire, err)
		}
	}
}

func TestFrames(t *testing.T) {
	types := []uint64{dataFrame, headersFrame, settingsFrame, goawayFrame, 0x21, 1 << 40, 0x9}
	bodies := [][]byte{[]byte("body"), encodeFields(nil, field{":status", "200"}), {1, 0, 7, 0}, appendVarint(nil, 128), nil, {0}, nil}
	var wire []byte
	var r frameReader
	var gotTypes []uint64
	var gotBodies [][]byte
	begin := func(typ, length uint64) error {
		gotTypes = append(gotTypes, typ)
		gotBodies = append(gotBodies, nil)
		return nil
	}
	payload := func(p []byte, _ bool) error {
		i := len(gotBodies) - 1
		gotBodies[i] = append(gotBodies[i], p...)
		return nil
	}
	for i, typ := range types {
		wire = appendFrame(wire, typ, bodies[i])
	}
	for i := range wire {
		if err := r.feed(wire[i:i+1], i == len(wire)-1, begin, payload); err != nil {
			t.Fatal(err)
		}
	}
	if !reflect.DeepEqual(gotTypes, types) || !reflect.DeepEqual(gotBodies, bodies) {
		t.Fatalf("frames %v: %x", gotTypes, gotBodies)
	}
	for _, b := range [][]byte{{0x40}, {0}, {0, 2, 0}} {
		r = frameReader{}
		if err := r.feed(b, true, begin, payload); err != frameError {
			t.Fatalf("truncated %x: %v", b, err)
		}
	}
}

func TestSettings(t *testing.T) {
	for _, b := range [][]byte{{1, 0, 7, 0}, {1, 5, 7, 1, 0x21, 0}} {
		if _, err := parseSettings(b); err != nil {
			t.Fatal(err)
		}
	}
	for _, b := range [][]byte{{1}, {1, 0, 1, 0}, {2, 0}, {5, 0}, {0x40}} {
		if _, err := parseSettings(b); err != settingsError {
			t.Fatalf("settings %x: %v", b, err)
		}
	}
}
