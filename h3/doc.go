// Package h3 implements HTTP/3 file downloads and HTTP Datagrams over QUIC.
//
// The DATAGRAM request method is a private HTTP extension. It opts the
// request into exchanging opaque, unreliable messages in both directions.
// The responder returns 200 and keeps its send side open until the client
// finishes the request. The request and response carry no reliable body.
// File-serving GET requests have no datagram semantics.
//
// Set quic.Config.MaxDatagramFrameSize (65535 is recommended) before opening
// a QUIC connection directly. The udp package enables it for h3.
// HTTP Datagrams use 1-RTT QUIC packets. Capsule Protocol, server push,
// CONNECT, PRIORITY_UPDATE, and HTTP/3 early requests are out of scope. Unknown
// unidirectional streams (including push) and extension frames are consumed
// and discarded. The server validates MAX_PUSH_ID and never pushes.
//
// QPACK uses only static entries and literals. The local encoder and decoder
// streams carry only their stream types. A peer can omit its QPACK streams
// without delaying requests. If it opens them, they must remain open.
// The peer may send Set Dynamic Table Capacity(0). All other encoder
// instructions cause a QPACK_ENCODER_STREAM_ERROR (0x201) connection error.
package h3
