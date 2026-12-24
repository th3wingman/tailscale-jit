package jit

import (
	"context"
	"crypto/x509"
	"maps"
)

const (
	mobileRenewalTTL    int64 = 7776000 // 90 days
	mobileRenewalWindow int64 = 2592000 // 30 days
)

// MobileRenewal contains public certificate material only; never log responses.
type MobileRenewal struct {
	Expires    int64  `json:"expires"`
	ClientCert string `json:"client_cert"`
}

// A previous pin has its own original expiry, never the replacement's expiry.
func (r mobileRecord) certExpiry(pin string) int64 {
	if pin != "" && pin == r.CertHash {
		return r.Expires
	}
	if pin != "" && pin == r.PreviousCertHash {
		return r.PreviousExpires
	}
	return 0
}

// Renew serializes with enrollment, revocation and policy changes. The token,
// identity and decision key are unchanged. The caller cannot supply a new key:
// the replacement uses only the authenticated, pinned transport leaf's SPKI.
func (m *Mobile) Renew(ctx context.Context, d MobileDevice, certDER []byte) (MobileRenewal, error) {
	rec, err := m.record(d)
	if err != nil {
		return MobileRenewal{}, err
	}
	if err := m.human(ctx, rec.actor()); err != nil {
		return MobileRenewal{}, err
	}
	if err := ctx.Err(); err != nil {
		return MobileRenewal{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.activeLocked(d) {
		return MobileRenewal{}, m.inactiveLocked(d)
	}
	if mobileHash(certDER) != d.certHash {
		return MobileRenewal{}, mobileUnauthorized
	}
	r := m.devices[d.tokenHash]
	if d.certHash == r.PreviousCertHash {
		// A committed renewal with a lost response must return identical DER
		// even after restart, and may never slide the replacement expiry.
		return MobileRenewal{Expires: r.Expires, ClientCert: r.ClientCert}, nil
	}
	now := m.svc.now().Unix()
	if r.Expires-now > mobileRenewalWindow {
		return MobileRenewal{}, newErr(409, "early_renewal", "mobile credential is not due for renewal")
	}
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return MobileRenewal{}, mobileUnauthorized
	}
	spki, err := x509.MarshalPKIXPublicKey(cert.PublicKey)
	if err != nil {
		return MobileRenewal{}, err
	}
	expires := now + mobileRenewalTTL
	der, err := issueClientCert(mobileEncoding.EncodeToString(spki), now, expires)
	if err != nil {
		return MobileRenewal{}, err
	}
	// Certificate work must not carry a request past its original lifetime.
	if !m.activeLocked(d) {
		return MobileRenewal{}, m.inactiveLocked(d)
	}
	if err := ctx.Err(); err != nil {
		return MobileRenewal{}, err
	}
	r.PreviousCertHash, r.PreviousExpires = r.CertHash, r.Expires
	r.CertHash, r.Expires, r.ClientCert = mobileHash(der), expires, mobileEncoding.EncodeToString(der)
	devices := maps.Clone(m.devices)
	devices[d.tokenHash] = r
	// One SQLite settings upsert commits the DER, both pins and both expiry
	// values together. A failed write leaves all in-memory access unchanged.
	if err := m.saveLocked(devices, m.disabled, false); err != nil {
		return MobileRenewal{}, err
	}
	return MobileRenewal{Expires: expires, ClientCert: r.ClientCert}, nil
}
