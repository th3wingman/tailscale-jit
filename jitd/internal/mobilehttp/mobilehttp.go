// Package mobilehttp is the public (Funnel) face of jitd for the mobile
// approver app. It is an internet-facing authorization boundary: its own
// mux with only the contract routes, nothing shared with the private handler.
// Identity requires both a pinned client certificate and its enrolled token.
package mobilehttp

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"

	"github.com/atoonk/tailscale-jit/jitd/internal/jit"
)

// Backend is implemented by *jit.Mobile.
type Backend interface {
	EnrollWithRenewal(id jit.Identity, secret, publicKey, signature, transportKey, transportSignature string, renewal bool) (jit.MobileEnrollment, error)
	Renew(ctx context.Context, d jit.MobileDevice, certDER []byte) (jit.MobileRenewal, error)
	ClientLifetime(*x509.Certificate) (<-chan struct{}, error)
	SwitchState() (bool, <-chan struct{})
	Authenticate(token string, certDER []byte) (jit.MobileDevice, error)
	Subscribe(d jit.MobileDevice) (<-chan struct{}, func(), error)
	List(ctx context.Context, d jit.MobileDevice) (jit.MobileList, error)
	History(ctx context.Context, d jit.MobileDevice) (jit.MobileHistory, error)
	Detail(ctx context.Context, d jit.MobileDevice, id string) (jit.MobileDetail, error)
	Decide(ctx context.Context, d jit.MobileDevice, id, action, nonce, signature, note string) (jit.MobileResult, error)
}

const (
	maxBody      = 8 << 10
	maxStreams   = 256
	maxPerDevice = 3
	pingEvery    = 25 * time.Second
	pingTimeout  = 10 * time.Second
	writeTimeout = 10 * time.Second
	maxNoteBytes = maxBody
)

// Handler serves the public routes.
type Handler struct {
	B    Backend
	Host string // Funnel DNS name; other Host headers are refused
	Log  *slog.Logger
	// Ctx ends all event streams (server shutdown). Defaults to Background.
	Ctx context.Context

	mu         sync.Mutex // guards both stream limits
	streams    int
	perDevice  map[string]int
	nodeRL     limiter
	enrollRL   limiter // all enrollment attempts (per source and global)
	authFailRL limiter // failed credentials, per source
	decideRL   limiter // per device
	renewRL    limiter // per device; bounds certificate issuance and retries
	readRL     limiter // per device, shared by inbox, history and detail
	logRL      limiter // fixed keys only; bound generic operational warnings
}

// Handler returns the router. Everything else is 404/405.
func (h *Handler) Handler() http.Handler {
	if h.Log == nil {
		h.Log = slog.Default()
	}
	if h.Ctx == nil {
		h.Ctx = context.Background()
	}
	h.perDevice = map[string]int{}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /push/v1/events", h.events)
	mux.HandleFunc("POST /mobile/v1/renew", h.auth(h.renew))
	mux.HandleFunc("GET /mobile/v1/requests", h.auth(h.list))
	mux.HandleFunc("GET /mobile/v1/history", h.auth(h.history))
	mux.HandleFunc("GET /mobile/v1/requests/{id}", h.auth(h.detail))
	mux.HandleFunc("POST /mobile/v1/requests/{id}/approve", h.auth(h.decide("approve")))
	mux.HandleFunc("POST /mobile/v1/requests/{id}/decline", h.auth(h.decide("decline")))
	mux.HandleFunc("POST /mobile/v1/requests/{id}/cancel", h.auth(h.decide("cancel")))
	return h.wrap(mux)
}

// wrap applies host checking, headers and path-only logging. Query strings,
// headers and bodies are never logged.
func (h *Handler) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hd := w.Header()
		hd.Set("Cache-Control", "no-store")
		hd.Set("X-Content-Type-Options", "nosniff")
		if h.Host != "" && !strings.EqualFold(hostOnly(r.Host), h.Host) {
			writeErr(w, http.StatusMisdirectedRequest, "unknown_host", "unknown host")
			return
		}
		if r.URL.RawQuery != "" || r.URL.ForceQuery {
			writeErr(w, http.StatusBadRequest, "bad_request", "no query accepted")
			return
		}
		sw := &statusWriter{ResponseWriter: w}
		next.ServeHTTP(sw, r)
		h.Log.Debug("mobile", "path", logPath(r), "status", sw.status)
	})
}

func logPath(r *http.Request) string {
	if r.Pattern != "" {
		return r.Pattern
	}
	return "(unmatched)"
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (s *statusWriter) WriteHeader(c int)           { s.status = c; s.ResponseWriter.WriteHeader(c) }
func (s *statusWriter) Unwrap() http.ResponseWriter { return s.ResponseWriter }

func hostOnly(h string) string {
	if hp, _, err := net.SplitHostPort(h); err == nil {
		h = hp
	}
	return strings.TrimSuffix(strings.Trim(h, "[]"), ".")
}

type srcCtxKey struct{}

// WithSource returns ctx carrying the trusted client source (Funnel's
// FunnelConn.Src, set by Serve's ConnContext). Never taken from headers.
func WithSource(ctx context.Context, a netip.Addr) context.Context {
	a = a.Unmap()
	if a.Is6() { // one client may rotate within a /64
		p, _ := a.Prefix(64)
		a = p.Addr()
	}
	return context.WithValue(ctx, srcCtxKey{}, a.String())
}

// srcKey is the limiter key for the client. Without a trusted source (only
// in tests; Serve always sets one) it falls back to RemoteAddr's host.
func srcKey(r *http.Request) string {
	if k, ok := r.Context().Value(srcCtxKey{}).(string); ok {
		return k
	}
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]any{"error": map[string]string{"code": code, "message": msg}})
}

// fail maps a backend error. Internal details never reach the client.
func (h *Handler) fail(w http.ResponseWriter, err error) {
	st := jit.MobileStatus(err)
	var je *jit.Error
	switch {
	case errors.As(err, &je) && st < 500:
		writeErr(w, st, je.Code, je.Message)
	case st >= 500 && st != 500:
		writeErr(w, st, "unavailable", "temporarily unavailable")
	default:
		h.warn("mobile backend unavailable")
		writeErr(w, http.StatusInternalServerError, "internal", "internal error")
	}
}

// Only fixed messages reach operational logs, never raw backend errors,
// credentials, identities, addresses, request IDs or review/history contents.
func (h *Handler) warn(message string) {
	if h.logRL.allow(message, 1, time.Minute) {
		h.Log.Warn(message)
	}
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "malformed JSON body")
		return false
	}
	if _, err := dec.Token(); err != io.EOF {
		writeErr(w, http.StatusBadRequest, "bad_request", "malformed JSON body")
		return false
	}
	return true
}

const EnrollmentPath = "/mobile/v1/enroll"

// EnrollmentHandler belongs only on private tsnet TLS, never on Funnel.
func (h *Handler) EnrollmentHandler(resolver jit.Resolver) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+EnrollmentPath, func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || r.Header.Get("Origin") != "" || r.Header.Get("Sec-Fetch-Site") != "" || h.Host == "" || !strings.EqualFold(r.TLS.ServerName, h.Host) {
			writeErr(w, 403, "forbidden", "private TLS required")
			return
		}
		h.enroll(w, r, resolver)
	})
	return h.wrap(mux)
}

func (h *Handler) enroll(w http.ResponseWriter, r *http.Request, resolver jit.Resolver) {
	// Per real source first, then a generous global ceiling that only
	// bounds work; it is not meant to be reachable by one client.
	if !h.enrollRL.allow(srcKey(r), 10, 10*time.Minute) || !h.enrollRL.allow("*", 2000, 10*time.Minute) {
		writeErr(w, http.StatusTooManyRequests, "rate_limited", "too many attempts")
		return
	}
	id, err := resolver.Resolve(r.Context(), r)
	if err != nil {
		writeErr(w, 403, "forbidden", "identity required")
		return
	}
	if !h.nodeRL.allow(id.DeviceID, 10, 10*time.Minute) {
		writeErr(w, 429, "rate_limited", "too many attempts")
		return
	}
	var req struct {
		TransportKey       string `json:"transport_key"`
		TransportSignature string `json:"transport_signature"`
		Secret             string `json:"secret"`
		PublicKey          string `json:"public_key"`
		Signature          string `json:"signature"`
	}
	if !decode(w, r, &req) {
		return
	}
	caps := r.Header.Values("X-JIT-Renewal")
	renewal := len(caps) == 1 && caps[0] == "1"
	res, err := h.B.EnrollWithRenewal(id, req.Secret, req.PublicKey, req.Signature, req.TransportKey, req.TransportSignature, renewal)
	if err != nil {
		h.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func bearer(r *http.Request) string {
	a := r.Header.Get("Authorization")
	if len(a) > 7 && strings.EqualFold(a[:7], "bearer ") {
		return strings.TrimSpace(a[7:])
	}
	return ""
}

// authenticate resolves the device or writes 401/429. A valid credential is
// never throttled: the token is always checked first, and failures only
// count against their own trusted source.
func (h *Handler) authenticate(w http.ResponseWriter, r *http.Request) (jit.MobileDevice, bool) {
	src := srcKey(r)
	tok := bearer(r)
	var err error
	var d jit.MobileDevice
	if tok == "" || len(tok) > 512 || r.TLS == nil || len(r.TLS.PeerCertificates) != 1 {
		err = errors.New("no credential")
	} else if d, err = h.B.Authenticate(tok, r.TLS.PeerCertificates[0].Raw); err == nil {
		caps := r.Header.Values("X-JIT-Own-Cancel")
		d.OwnCancel = len(caps) == 1 && caps[0] == "1"
		return d, true
	} else if st := jit.MobileStatus(err); st != http.StatusUnauthorized && st != http.StatusForbidden {
		h.fail(w, err)
		return jit.MobileDevice{}, false
	}
	if !h.authFailRL.allow(src, 30, 5*time.Minute) {
		writeErr(w, http.StatusTooManyRequests, "rate_limited", "too many attempts")
		return jit.MobileDevice{}, false
	}
	h.warn("mobile credential rejected")
	writeErr(w, http.StatusUnauthorized, "unauthorized", "credential required or rejected")
	return jit.MobileDevice{}, false
}

func (h *Handler) auth(f func(http.ResponseWriter, *http.Request, jit.MobileDevice)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		d, ok := h.authenticate(w, r)
		if ok {
			f(w, r, d)
		}
	}
}

func (h *Handler) renew(w http.ResponseWriter, r *http.Request, d jit.MobileDevice) {
	if !h.renewRL.allow(d.ID, 20, time.Minute) {
		writeErr(w, http.StatusTooManyRequests, "rate_limited", "too many requests")
		return
	}
	// Require an empty JSON object, not null, an array, or caller key material.
	var req map[string]json.RawMessage
	if !decode(w, r, &req) {
		return
	}
	if req == nil || len(req) != 0 {
		writeErr(w, http.StatusBadRequest, "bad_request", "empty JSON object required")
		return
	}
	res, err := h.B.Renew(r.Context(), d, r.TLS.PeerCertificates[0].Raw)
	if err != nil {
		h.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (h *Handler) list(w http.ResponseWriter, r *http.Request, d jit.MobileDevice) {
	if !h.readRL.allow(d.ID, 120, time.Minute) {
		writeErr(w, http.StatusTooManyRequests, "rate_limited", "too many requests")
		return
	}
	res, err := h.B.List(r.Context(), d)
	if err != nil {
		h.fail(w, err)
		return
	}
	// Older clients turn every new inbox item into a notification. While
	// paused, send those clients an empty snapshot instead of leaking alerts.
	if res.NotificationsPaused && r.Header.Get("X-JIT-Notification-Policy") != "1" {
		res = jit.MobileList{Requests: []jit.MobileReview{}}
	}
	writeJSON(w, http.StatusOK, res)
}

func (h *Handler) history(w http.ResponseWriter, r *http.Request, d jit.MobileDevice) {
	if !h.readRL.allow(d.ID, 120, time.Minute) {
		writeErr(w, http.StatusTooManyRequests, "rate_limited", "too many requests")
		return
	}
	// GET accepts neither a JSON object nor ignored caller-supplied bytes.
	// Read at most one byte so even chunked bodies cannot consume unbounded
	// work. The existing server read deadline bounds a stalled sender.
	var one [1]byte
	if n, err := io.ReadFull(r.Body, one[:]); n != 0 || err != io.EOF {
		writeErr(w, http.StatusBadRequest, "bad_request", "no body accepted")
		return
	}
	// Older clients reject unknown JSON fields. Opt in on this request only.
	values := r.Header.Values("X-JIT-History-Context")
	d.HistoryContext = len(values) == 1 && values[0] == "1"
	res, err := h.B.History(r.Context(), d)
	if err != nil {
		h.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (h *Handler) detail(w http.ResponseWriter, r *http.Request, d jit.MobileDevice) {
	if !h.readRL.allow(d.ID, 120, time.Minute) {
		writeErr(w, http.StatusTooManyRequests, "rate_limited", "too many requests")
		return
	}
	res, err := h.B.Detail(r.Context(), d, r.PathValue("id"))
	if err != nil {
		h.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (h *Handler) decide(action string) func(http.ResponseWriter, *http.Request, jit.MobileDevice) {
	return func(w http.ResponseWriter, r *http.Request, d jit.MobileDevice) {
		if action == "cancel" && !d.OwnCancel {
			writeErr(w, 404, "not_found", "not found")
			return
		}
		if !h.decideRL.allow(d.ID, 20, time.Minute) {
			writeErr(w, http.StatusTooManyRequests, "rate_limited", "too many requests")
			return
		}
		var req struct {
			Nonce     string          `json:"nonce"`
			Signature string          `json:"signature"`
			Note      json.RawMessage `json:"note"`
		}
		if !decode(w, r, &req) {
			return
		}
		note := ""
		if action == "decline" {
			if req.Note == nil || json.Unmarshal(req.Note, &note) != nil || note == "" {
				writeErr(w, http.StatusBadRequest, "bad_request", "note required")
				return
			}
		} else if req.Note != nil && (action == "cancel" || string(req.Note) != "null") {
			writeErr(w, http.StatusBadRequest, "bad_request", "note not accepted")
			return
		}
		res, err := h.B.Decide(r.Context(), d, r.PathValue("id"), action, req.Nonce, req.Signature, note)
		if err != nil {
			h.fail(w, err)
			return
		}
		writeJSON(w, http.StatusOK, res)
	}
}

// events is the WebSocket stream: text "changed" only, scoped to the device.
func (h *Handler) reserveStream(id string) string {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.streams >= maxStreams {
		return "too many streams"
	}
	if h.perDevice[id] >= maxPerDevice {
		return "too many streams for this device"
	}
	h.streams++
	h.perDevice[id]++
	return ""
}

func (h *Handler) releaseStream(id string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.streams--
	if h.perDevice[id]--; h.perDevice[id] == 0 {
		delete(h.perDevice, id)
	}
}

func (h *Handler) events(w http.ResponseWriter, r *http.Request) {
	d, ok := h.authenticate(w, r)
	if !ok {
		return
	}
	if reason := h.reserveStream(d.ID); reason != "" {
		writeErr(w, http.StatusTooManyRequests, "rate_limited", reason)
		return
	}
	defer h.releaseStream(d.ID)

	ch, cancel, err := h.B.Subscribe(d)
	if err != nil {
		h.fail(w, err)
		return
	}
	defer cancel()

	// Native client: no Origin header, so no origin patterns are needed;
	// coder/websocket rejects a mismatched browser Origin.
	c, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	defer c.CloseNow()
	c.SetReadLimit(512)
	// Only reads control frames (ping/pong/close); data from the client ends the stream.
	ctx, stop := context.WithDeadline(h.Ctx, time.Unix(d.Expires, 0))
	defer stop()
	go func() {
		select {
		case <-d.Revoked():
		case <-ctx.Done():
		}
		// Also interrupt blocked writes/pings exactly at the presented leaf's
		// expiry; rotating the enrollment must not prolong this stream.
		c.CloseNow()
	}()
	go func() {
		defer stop()
		for {
			if _, _, err := c.Read(ctx); err != nil {
				return
			}
		}
	}()
	// Hard stop at credential expiry even if the backend misses it.
	var expire <-chan time.Time
	if d.Expires > 0 {
		t := time.NewTimer(time.Until(time.Unix(d.Expires, 0)))
		defer t.Stop()
		expire = t.C
	}
	tick := time.NewTicker(pingEvery)
	defer tick.Stop()
	send := func(f func(context.Context) error) bool {
		wctx, wc := context.WithTimeout(ctx, writeTimeout)
		defer wc()
		return f(wctx) == nil
	}
	// First frame lets the client sync immediately after connect.
	if !send(func(x context.Context) error { return c.Write(x, websocket.MessageText, []byte("changed")) }) {
		return
	}
	for {
		select {
		case _, open := <-ch:
			if !open {
				// May also be an emergency suspension; do not instruct unpair.
				return
			}
			if !send(func(x context.Context) error { return c.Write(x, websocket.MessageText, []byte("changed")) }) {
				return
			}
		case <-tick.C:
			pctx, pc := context.WithTimeout(ctx, pingTimeout)
			err := c.Ping(pctx)
			pc()
			if err != nil {
				return
			}
		case <-expire:
			c.Close(websocket.StatusPolicyViolation, "expired")
			return
		case <-ctx.Done():
			c.Close(websocket.StatusGoingAway, "")
			return
		}
	}
}

// limiter is a small sliding-window counter keyed by string.
type limiter struct {
	mu sync.Mutex
	m  map[string][]time.Time
}

func (l *limiter) prune(k string, win time.Duration, now time.Time) []time.Time {
	ts := l.m[k]
	i := 0
	for i < len(ts) && now.Sub(ts[i]) > win {
		i++
	}
	ts = ts[i:]
	if len(ts) == 0 {
		delete(l.m, k)
		return nil
	}
	l.m[k] = ts
	return ts
}

// allow records an event and reports whether it is within n per win.
func (l *limiter) allow(k string, n int, win time.Duration) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.m == nil {
		l.m = map[string][]time.Time{}
	}
	now := time.Now()
	ts := l.prune(k, win, now)
	if len(ts) >= n {
		return false
	}
	if len(l.m) >= 20000 { // bound memory; fail open rather than lock out others
		l.sweep(now)
		if len(l.m) >= 20000 {
			return true
		}
	}
	l.m[k] = append(ts, now)
	return true
}

// sweep drops keys whose events are all older than the longest window used.
func (l *limiter) sweep(now time.Time) {
	for k, ts := range l.m {
		if len(ts) == 0 || now.Sub(ts[len(ts)-1]) > time.Hour {
			delete(l.m, k)
		}
	}
}
