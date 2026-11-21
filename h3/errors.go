package h3

import "fmt"

type errorCode uint64

const (
	NoError                            = 0x100
	generalProtocolError     errorCode = 0x101
	internalError            errorCode = 0x102
	streamCreationError      errorCode = 0x103
	closedCriticalStream     errorCode = 0x104
	frameUnexpected          errorCode = 0x105
	frameError               errorCode = 0x106
	excessiveLoad            errorCode = 0x107
	idError                  errorCode = 0x108
	settingsError            errorCode = 0x109
	missingSettings          errorCode = 0x10a
	requestRejected          errorCode = 0x10b
	requestIncomplete        errorCode = 0x10d
	messageError             errorCode = 0x10e
	qpackDecompressionFailed errorCode = 0x200
	qpackEncoderStreamError  errorCode = 0x201
	qpackDecoderStreamError  errorCode = 0x202
)

func (e errorCode) Error() string { return fmt.Sprintf("HTTP/3 application error %#x", uint64(e)) }

// ErrorCode returns the HTTP/3 connection close code for a session error.
func ErrorCode(err error) uint64 {
	if code, ok := err.(errorCode); ok {
		return uint64(code)
	}
	return uint64(internalError)
}
