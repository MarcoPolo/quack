package quic

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"strings"
	"testing"
)

func hexBytes(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.Join(strings.Fields(s), ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}
func expectHex(t *testing.T, name string, got []byte, want string) {
	t.Helper()
	if !bytes.Equal(got, hexBytes(t, want)) {
		t.Fatalf("%s = %x, want %s", name, got, want)
	}
}

// RFC 9001, Appendices A.1 and A.2.
func TestInitialVector(t *testing.T) {
	checkClientInitialVector(t, Version1,
		"c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea",
		"3c199828fd139efd216c155ad844cc81fb82fa8d7446fa7d78be803acdda951b",
		"fa044b2f42a3fd3b46fb255c", "c300000001088394c8f03e5157080000449e00000002",
		"437b9aec36", "73fa0210cb4a5a17dc10b9dc98e5cc359ba1c20fe7c0e93a9e1dcb473c37e097")
}

// RFC 9369, Appendices A.1 and A.2.
func TestV2ClientInitialVector(t *testing.T) {
	checkClientInitialVector(t, Version2,
		"14ec9d6eb9fd7af83bf5a668bc17a7e283766aade7ecd0891f70f9ff7f4bf47b",
		"0263db1782731bf4588e7e4d93b7463907cb8cd8200b5da55a8bd488eafc37c1",
		"91f73e2351d8fa91660e909f", "d36b3343cf088394c8f03e5157080000449e00000002",
		"94a0c95e80", "b0b766fe7e762577072d3365cc4f9635809210cba301a67f8457f5e6fdac5c68")
}

func checkClientInitialVector(t *testing.T, version uint32, clientSecret, serverSecret, iv, headerHex, maskHex, digestHex string) {
	t.Helper()
	client, server := initialSecretsVersion(hexBytes(t, "8394c8f03e515708"), version)
	expectHex(t, "client secret", client, clientSecret)
	expectHex(t, "server secret", server, serverSecret)
	var k packetKey
	if err := k.initVersion(tls.TLS_AES_128_GCM_SHA256, client, version); err != nil {
		t.Fatal(err)
	}
	expectHex(t, "client IV", k.iv[:], iv)
	header := hexBytes(t, headerHex)
	payload := make([]byte, 1162)
	copy(payload, hexBytes(t, `
		060040f1010000ed0303ebf8fa56f129 39b9584a3896472ec40bb863cfd3e868
		04fe3a47f06a2b69484c000004130113 02010000c000000010000e00000b6578
		616d706c652e636f6dff01000100000a 00080006001d00170018001000070005
		04616c706e0005000501000000000033 00260024001d00209370b2c9caa47fba
		baf4559fedba753de171fa71f50f1ce1 5d43e994ec74d748002b000302030400
		0d0010000e0403050306030203080408 050806002d00020101001c0002400100
		3900320408ffffffffffffffff050480 00ffff07048000ffff08011001048000
		75300901100f088394c8f03e51570806 048000ffff
	`))
	packet := k.aead.Seal(bytes.Clone(header), k.packetNonce(2), payload, header)
	sample := packet[len(header) : len(header)+16]
	mask := k.headerMask(sample)
	expectHex(t, "header mask", mask[:5], maskHex)
	packet[0] ^= mask[0] & 0xf
	for i := range 4 {
		packet[len(header)-4+i] ^= mask[1+i]
	}
	digest := sha256.Sum256(packet)
	expectHex(t, "protected Initial SHA-256", digest[:], digestHex)
	mask = k.headerMask(sample)
	packet[0] ^= mask[0] & 0xf
	for i := range 4 {
		packet[len(header)-4+i] ^= mask[1+i]
	}
	plain, err := k.aead.Open(nil, k.packetNonce(2), packet[len(header):], packet[:len(header)])
	if err != nil || !bytes.Equal(plain, payload) {
		t.Fatalf("Initial unprotect: %v", err)
	}
}

// RFC 9001, Appendix A.5.
func TestChaChaVector(t *testing.T) {
	checkChaChaVector(t, Version1, "1223504755036d556342ee9361d253421a826c9ecdf3c7148684b36b714881f9",
		"aefefe7d03", "4cfe4189655e5cd55c41f69080575d7999c25a5bfb")
}

// RFC 9369, Appendix A.5.
func TestV2ChaChaVector(t *testing.T) {
	checkChaChaVector(t, Version2, "c69374c49e3d2a9466fa689e49d476db5d0dfbc87d32ceeaa6343fd0ae4c7d88",
		"97580e32bf", "5558b1c60ae7b6b932bc27d786f4bc2bb20f2162ba")
}

func checkChaChaVector(t *testing.T, version uint32, updated, maskHex, packetHex string) {
	t.Helper()
	var k, next packetKey
	secret := hexBytes(t, "9ac312a7f877468ebe69422748ad00a15443f18203a07d6060f688f30f21632b")
	if err := k.initVersion(tls.TLS_CHACHA20_POLY1305_SHA256, secret, version); err != nil {
		t.Fatal(err)
	}
	if err := k.next(&next); err != nil {
		t.Fatal(err)
	}
	expectHex(t, "updated secret", next.secret[:32], updated)
	pn := decodePN(654360560, 49140, 24)
	if pn != 654360564 {
		t.Fatalf("decoded packet number %d", pn)
	}
	header := hexBytes(t, "4200bff4")
	packet := k.aead.Seal(bytes.Clone(header), k.packetNonce(pn), []byte{1}, header)
	mask := k.headerMask(packet[5:])
	expectHex(t, "header mask", mask[:5], maskHex)
	packet[0] ^= mask[0] & 0x1f
	for i := range 3 {
		packet[1+i] ^= mask[1+i]
	}
	expectHex(t, "protected packet", packet, packetHex)
}
func TestVarintVectors(t *testing.T) {
	for _, v := range []struct {
		value uint64
		wire  string
	}{
		{37, "25"}, {15293, "7bbd"}, {494878333, "9d7f3e7d"}, {151288809941952652, "c2197c5eff14e88c"},
	} {
		expectHex(t, "encoded integer", varint(nil, v.value), v.wire)
		r := reader{b: hexBytes(t, v.wire)}
		if n := r.v(); r.bad || n != v.value || len(r.b) != 0 {
			t.Fatalf("decoding %s returned %d", v.wire, n)
		}
	}
}
