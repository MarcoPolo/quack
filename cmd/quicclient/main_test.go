package main

import (
	"strings"
	"testing"
)

func TestEarlyRequestPathLimit(t *testing.T) {
	short := "/" + strings.Repeat("a", 250)
	long := "/" + strings.Repeat("b", 2048)
	for _, test := range []struct {
		name             string
		paths            []string
		configured, want int
	}{
		{name: "short", paths: []string{short, short}, want: 1200},
		{name: "long", paths: []string{short, long}},
		{name: "explicit", paths: []string{short}, configured: 1452, want: 1452},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := earlyRequestPathLimit(test.configured, test.paths); got != test.want {
				t.Fatalf("send path ceiling = %d, want %d", got, test.want)
			}
		})
	}
}
