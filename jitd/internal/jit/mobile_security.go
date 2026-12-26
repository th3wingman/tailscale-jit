package jit

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"strings"
	"time"
)

func mobileHuman(id Identity) bool {
	return !id.Tagged() && id.DeviceID != "" && id.Via == "" && mobileField(id.Login) && strings.Contains(id.Login, "@")
}

// The trust anchor is the enrolled leaf fingerprint, NOT an issuer. Discard
// the one-use issuer key immediately; only replacement public DER is persisted.
func issueClientCert(key string, now, expires int64) ([]byte, error) {
	spki, err := mobileEncoding.DecodeString(key)
	if err != nil {
		return nil, err
	}
	pub, err := x509.ParsePKIXPublicKey(spki)
	if err != nil {
		return nil, err
	}
	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	issuer := &x509.Certificate{Subject: pkix.Name{CommonName: "JIT mobile issuer"}}
	leaf := &x509.Certificate{
		Subject: pkix.Name{CommonName: "JIT mobile"},
		// Allow modest handset clock skew without extending server access.
		NotBefore: time.Unix(now, 0).Add(-3 * time.Minute), NotAfter: time.Unix(expires, 0),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	return x509.CreateCertificate(rand.Reader, leaf, issuer, pub, signer)
}

// TLS verifies possession of the private key. Only exact live leaf pins pass.
func (m *Mobile) VerifyClient(cert *x509.Certificate) error {
	_, err := m.ClientLifetime(cert)
	return err
}

func (m *Mobile) ClientLifetime(cert *x509.Certificate) (<-chan struct{}, error) {
	if cert == nil {
		return nil, mobileUnauthorized
	}
	pin := mobileHash(cert.Raw)
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.svc.now()
	if !m.disabled && !now.Before(cert.NotBefore) && now.Before(cert.NotAfter) {
		for hash, r := range m.devices {
			if expires := r.certExpiry(pin); expires > now.Unix() && cert.NotAfter.Unix() == expires && mobilePolicyAllows(m.authPolicy, r.AuthPolicy) {
				if m.revoked[hash] == nil {
					m.revoked[hash] = make(chan struct{})
				}
				return m.revoked[hash], nil
			}
		}
	}
	return nil, mobileUnauthorized
}

// Revoked interrupts blocked WebSocket writes and pings, not just idle reads.
func (d MobileDevice) Revoked() <-chan struct{} { return d.revoked }

// SwitchState provides an atomic snapshot and a broadcast on the next change.
func (m *Mobile) SwitchState() (disabled bool, changed <-chan struct{}) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.disabled, m.switched
}

var mobileDisabled = newErr(503, "disabled", "mobile access disabled")

func (m *Mobile) inactiveLocked(d MobileDevice) error {
	if m.disabled {
		return mobileDisabled
	}
	if r, ok := m.devices[d.tokenHash]; ok && d.Expires > m.svc.now().Unix() && r.certExpiry(d.certHash) == d.Expires && mobilePolicyAllows(m.authPolicy, r.AuthPolicy) {
		return mobileDisabled
	}
	return mobileUnauthorized
}

type mobileSwitchEvent struct {
	AuthPolicy string `json:",omitempty"` // nonempty for auth-policy changes
	At         int64
	Actor      string
	Disabled   bool
}

func (m *Mobile) appendSwitchEvent(actor Identity, disabled bool, policy string) {
	m.switchAudit = append(m.switchAudit[max(0, len(m.switchAudit)-99):], mobileSwitchEvent{At: m.svc.now().Unix(), Actor: actor.Login, Disabled: disabled, AuthPolicy: policy})
}

// SetDisabled stops active sessions without revoking enrollments. The private
// handler verifies admin rights. Keep the last 100 administrative actions in
// the same atomic write as the switch, independent of request timelines.
func (m *Mobile) SetDisabled(actor Identity, disabled bool) error {
	if !mobileHuman(actor) {
		return forbidden("human identity required")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	previous := m.switchAudit
	m.appendSwitchEvent(actor, disabled, "")
	err := m.saveLocked(m.devices, disabled, disabled)
	if err != nil {
		m.switchAudit = previous
	}
	return err
}
