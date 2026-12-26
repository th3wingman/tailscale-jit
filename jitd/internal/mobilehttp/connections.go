package mobilehttp

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"sync"
	"time"
)

// Bound handshakes and idle HTTP connections. Attach a single watcher at
// first request, even for missing/invalid tokens. Hijacked streams have
// their own lifetime watcher independent of net/http.
func connectionGuard(b Backend) func(net.Conn, http.ConnState) {
	var mu sync.Mutex
	tracked := make(map[net.Conn]chan struct{})
	sources := make(map[string]int)
	return func(c net.Conn, state http.ConnState) {
		mu.Lock()
		defer mu.Unlock()
		switch state {
		case http.StateNew:
			source, _ := connContext(context.Background(), c).Value(srcCtxKey{}).(string)
			if len(tracked) >= 512 || sources[source] >= 32 {
				c.Close()
				return
			}
			tracked[c] = nil
			sources[source]++
		case http.StateActive:
			if done, ok := tracked[c]; !ok || done != nil {
				return
			}
			tc, ok := c.(*tls.Conn)
			if !ok {
				c.Close()
				return
			}
			cs := tc.ConnectionState()
			if len(cs.PeerCertificates) != 1 {
				tc.NetConn().Close()
				return
			}
			revoked, err := b.ClientLifetime(cs.PeerCertificates[0])
			if err != nil {
				tc.NetConn().Close()
				return
			}
			done := make(chan struct{})
			tracked[c] = done
			go func() {
				// The enrollment may be renewed while this TLS connection is
				// idle or processing a request. Its leaf lifetime never changes.
				expire := time.NewTimer(time.Until(cs.PeerCertificates[0].NotAfter))
				defer expire.Stop()
				select {
				case <-done:
					return
				case <-revoked:
				case <-expire.C:
				}
				tc.NetConn().Close()
			}()
		case http.StateClosed, http.StateHijacked:
			if _, ok := tracked[c]; !ok {
				return
			}
			source, _ := connContext(context.Background(), c).Value(srcCtxKey{}).(string)
			if sources[source]--; sources[source] == 0 {
				delete(sources, source)
			}
			if done := tracked[c]; done != nil {
				close(done)
			}
			delete(tracked, c)
		}
	}
}
