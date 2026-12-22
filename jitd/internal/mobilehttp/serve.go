package mobilehttp

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"

	"tailscale.com/ipn"

	"tailscale.com/tsnet"
)

// Port is the Funnel port used; distinct from the private 80/443.
const Port = 8443

// Origin is the public origin for a Funnel DNS name.
func Origin(dns string) string { return fmt.Sprintf("https://%s:%d", dns, Port) }

func funnelTLS(h *Handler, get func(*tls.ClientHelloInfo) (*tls.Certificate, error)) *tls.Config {
	return &tls.Config{
		MinVersion:             tls.VersionTLS13,
		SessionTicketsDisabled: true,
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if !strings.EqualFold(hello.ServerName, h.Host) {
				return nil, errors.New("unexpected server name")
			}
			return get(hello)
		},
		// Require TLS proof of possession, then check the server-side leaf pin
		// rather than trusting any system CA or a client-supplied chain.
		ClientAuth: tls.RequireAnyClientCert,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) != 1 {
				return errors.New("expected one client leaf")
			}
			_, err := h.B.ClientLifetime(cs.PeerCertificates[0])
			return err
		},
	}
}

// Serve closes Funnel on emergency suspension, then waits for re-enable.
func Serve(ctx context.Context, srv *tsnet.Server, h *Handler, log *slog.Logger) error {
	lc, err := srv.LocalClient()
	if err != nil {
		return err
	}
	st, err := srv.Up(ctx)
	if err != nil || len(st.CertDomains) == 0 || !strings.EqualFold(st.CertDomains[0], h.Host) {
		return errors.New("mobile certificate hostname unavailable")
	}
	// A stale entry from a prior crash would defeat tsnet's remove-on-close.
	sc, err := lc.GetServeConfig(ctx)
	if err != nil {
		return err
	}
	if sc != nil {
		hp := ipn.HostPort(fmt.Sprintf("%s:%d", h.Host, Port))
		for name, on := range sc.AllowFunnel {
			if on && name != hp {
				return errors.New("unexpected Funnel entry")
			}
		}
		if len(sc.Foreground) > 0 || sc.TCP[Port] != nil {
			return errors.New("conflicting Serve configuration")
		}
		if sc.AllowFunnel[hp] {
			delete(sc.AllowFunnel, hp)
			if err := lc.SetServeConfig(ctx, sc); err != nil {
				return err
			}
		}
	}
	cfg := funnelTLS(h, lc.GetCertificate)
	return serveWhileEnabled(ctx, h, log, func() (net.Listener, error) {
		return srv.ListenFunnel("tcp", fmt.Sprintf(":%d", Port), tsnet.FunnelOnly(), tsnet.FunnelTLSConfig(cfg))
	})
}

func serveWhileEnabled(ctx context.Context, h *Handler, log *slog.Logger, listen func() (net.Listener, error)) error {
	h.Ctx = ctx
	handler := h.Handler()
	for ctx.Err() == nil {
		disabled, changed := h.B.SwitchState()
		if disabled {
			select {
			case <-ctx.Done():
				return nil
			case <-changed:
				continue
			}
		}
		ln, err := listen()
		if err != nil {
			return fmt.Errorf("funnel listen: %w", err)
		}
		hs := &http.Server{
			Handler:           handler,
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       30 * time.Second,
			IdleTimeout:       120 * time.Second,
			MaxHeaderBytes:    16 << 10,
			// No WriteTimeout: it would also kill healthy upgraded streams;
			// stream writes carry their own deadlines.
			// Trusted client source from the Funnel ingress, not from headers.
			ConnContext: connContext,
			ConnState:   connectionGuard(h.B),
			ErrorLog:    quietHTTPLog,
		}
		done := make(chan error, 1)
		go func() { done <- hs.Serve(ln) }()
		log.Info("mobile funnel listening", "port", Port)
		select {
		case <-ctx.Done():
		case <-changed:
		case err := <-done:
			hs.Close()
			return err
		}
		if err := hs.Close(); err != nil {
			return err
		}
		if err := <-done; err != nil && !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		log.Info("mobile funnel stopped")
	}
	return nil
}

// TLS parser errors can contain attacker-controlled content.
var quietHTTPLog = log.New(io.Discard, "", 0)

// connContext attaches the trusted client source from the Funnel ingress
// (never from headers) to each connection's context.
func connContext(ctx context.Context, c net.Conn) context.Context {
	if tc, ok := c.(*tls.Conn); ok {
		c = tc.NetConn()
	}
	if fc, ok := c.(*ipn.FunnelConn); ok && fc.Src.IsValid() {
		return WithSource(ctx, fc.Src.Addr())
	}
	return context.WithValue(ctx, srcCtxKey{}, "unknown")
}
