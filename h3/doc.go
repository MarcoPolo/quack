// Package h3 implements HTTP/3 file downloads over QUIC.
//
// It only initiates GET requests. Server push, CONNECT, PRIORITY_UPDATE,
// HTTP datagrams, and HTTP/3 early requests are out of scope. Unknown
// unidirectional streams (including push) and extension frames are consumed
// and discarded. The server validates MAX_PUSH_ID and never pushes.
//
// QPACK uses only static entries and literals. The local encoder and decoder
// streams carry only their stream types. A peer can omit its QPACK streams
// without delaying requests. If it opens them, they must remain open.
package h3
