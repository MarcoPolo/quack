//go:build !amd64

package main

const callgrindSupported = false

func callgrindRequest(uint64) {}
