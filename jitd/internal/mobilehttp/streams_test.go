package mobilehttp

import (
	"strconv"
	"testing"
)

func TestConcurrentStreamReservations(t *testing.T) {
	h := &Handler{perDevice: make(map[string]int)}
	for range maxPerDevice {
		if reason := h.reserveStream("one"); reason != "" {
			t.Fatal(reason)
		}
	}
	if h.reserveStream("one") == "" {
		t.Fatal("exceeded device limit")
	}

	// Hold every accepted reservation until all contenders have returned.
	start := make(chan struct{})
	results := make(chan bool)
	for i := range maxStreams {
		go func() {
			<-start
			results <- h.reserveStream(strconv.Itoa(i)) == ""
		}()
	}
	close(start)
	accepted := 0
	for range maxStreams {
		if <-results {
			accepted++
		}
	}
	if accepted != maxStreams-maxPerDevice || h.streams != maxStreams {
		t.Fatalf("accepted %d additional streams, total %d", accepted, h.streams)
	}
	if h.reserveStream("extra") == "" {
		t.Fatal("exceeded global limit")
	}
	for range maxPerDevice {
		h.releaseStream("one")
	}
	if _, ok := h.perDevice["one"]; ok || h.reserveStream("extra") != "" {
		t.Fatal("released slots not reclaimed")
	}
}
