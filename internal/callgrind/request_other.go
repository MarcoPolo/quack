//go:build !amd64

package callgrind

const Supported = false

func Request(uint64) {}
