// Package benchworker shares the quic-go HQ stream handling used by the benchmarks.
package benchworker

import (
	"context"
	"errors"
	"fmt"
	"io"

	qgo "github.com/quic-go/quic-go"
)

// OpenRequest opens an HQ stream, writes the request, and closes the write side.
func OpenRequest(ctx context.Context, conn *qgo.Conn, request string, beforeWrite func()) (*qgo.Stream, error) {
	s, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	if deadline, ok := ctx.Deadline(); ok {
		s.SetDeadline(deadline)
	}
	if beforeWrite != nil {
		beforeWrite()
	}
	if _, err := io.WriteString(s, request); err != nil {
		return nil, err
	}
	return s, s.Close()
}

// AcceptRequest reads through the request FIN, with a bounded buffer.
// The caller validates the returned request.
func AcceptRequest(ctx context.Context, conn *qgo.Conn, maxBytes int) (*qgo.Stream, []byte, error) {
	s, err := conn.AcceptStream(ctx)
	if err != nil {
		return nil, nil, err
	}
	if deadline, ok := ctx.Deadline(); ok {
		s.SetDeadline(deadline)
	}
	b, err := io.ReadAll(io.LimitReader(s, int64(maxBytes)+1))
	return s, b, err
}

// WaitForPeerClose verifies that the client closed the connection cleanly.
func WaitForPeerClose(ctx context.Context, conn *qgo.Conn) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-conn.Context().Done():
		var close *qgo.ApplicationError
		err := context.Cause(conn.Context())
		if !errors.As(err, &close) || !close.Remote || close.ErrorCode != 0 {
			return fmt.Errorf("expected clean peer close: %w", err)
		}
		return nil
	}
}
