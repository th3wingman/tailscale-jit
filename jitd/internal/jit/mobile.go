package jit

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"maps"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

const ViaMobile = "mobile"
const mobileSetting = "mobile.v1"

var mobileEncoding = base64.RawURLEncoding.Strict()

func mobileRandom() string {
	var b [32]byte
	rand.Read(b[:])
	return mobileEncoding.EncodeToString(b[:])
}
func mobileHash(b []byte) string { h := sha256.Sum256(b); return mobileEncoding.EncodeToString(h[:]) }
func mobileField(s string) bool {
	return s != "" && utf8.ValidString(s) && strings.IndexFunc(s, unicode.IsControl) < 0 && !strings.ContainsAny(s, "\u2028\u2029")
}
func mobileVerify(key, signature string, fields ...string) bool {
	// Require canonical SPKI so alternate encodings cannot bypass key separation.
	if len(key) > 256 || len(signature) > 128 || !mobileField(key) || !mobileField(signature) {
		return false
	}
	for _, f := range fields {
		if !mobileField(f) {
			return false
		}
	}
	b, err := mobileEncoding.DecodeString(key)
	if err != nil {
		return false
	}
	pub, err := x509.ParsePKIXPublicKey(b)
	if err != nil {
		return false
	}
	k, ok := pub.(*ecdsa.PublicKey)
	if !ok || k.Curve != elliptic.P256() {
		return false
	}
	canonical, err := x509.MarshalPKIXPublicKey(k)
	if err != nil || mobileEncoding.EncodeToString(canonical) != key {
		return false
	}
	sig, err := mobileEncoding.DecodeString(signature)
	if err != nil {
		return false
	}
	digest := sha256.Sum256([]byte(strings.Join(fields, "\n")))
	return ecdsa.VerifyASN1(k, digest[:], sig)
}
func MobileStatus(err error) int {
	if err == nil {
		return 200
	}
	return AsError(err).Status
}

var mobileUnauthorized = newErr(401, "unauthorized", "mobile credential invalid or expired")
var mobileLimited = newErr(429, "limited", "mobile limit reached")

// Only the private WhoIs handler can mint a pairing. Neither the bearer
// nor the pairing secret is persisted. A restart discards outstanding nonces.
type MobilePair struct {
	Origin     string `json:"origin"`
	Instance   string `json:"instance"`
	Login      string `json:"login"`
	Secret     string `json:"secret"`
	AuthPolicy string `json:"auth_policy"`
	attempts   int
	Expires    int64 `json:"expires"`
}
type MobileEnrollment struct {
	Instance   string `json:"instance"`
	Login      string `json:"login"`
	Enrollment string `json:"enrollment"`
	Token      string `json:"token"`
	ClientCert string `json:"client_cert"`
	Expires    int64  `json:"expires"`
}
type MobileDevice struct {
	OwnCancel      bool   `json:"-"` // request-scoped capability, never a grant
	HistoryContext bool   `json:"-"` // response shape only, not a visibility grant
	ID             string `json:"id"`
	Node           string `json:"node,omitempty"`
	Name           string `json:"name,omitempty"`
	Expires        int64  `json:"expires"`
	tokenHash      string
	certHash       string // presented TLS leaf; renewal never extends this capability
	revoked        <-chan struct{}
}
type mobileRecord struct {
	ID, Login, PublicKey, CertHash, Node, Name string
	AuthPolicy                                 string
	Expires                                    int64
	// Only replacement public DER is retained, for lost-response recovery.
	ClientCert, PreviousCertHash string `json:",omitempty"`
	PreviousExpires              int64  `json:",omitempty"`
}
type mobileState struct {
	Instance, Origin string
	AuthPolicy       string
	Disabled         bool
	SwitchAudit      []mobileSwitchEvent
	Devices          map[string]mobileRecord
}

type Mobile struct {
	svc              *Service
	origin, instance string
	// Lock order: Service.mu then Mobile.mu. Never call service operations
	// under Mobile.mu. Settings writes go directly to the store.
	mu          sync.Mutex
	disabled    bool
	authPolicy  string
	switched    chan struct{}
	switchAudit []mobileSwitchEvent
	revoked     map[string]chan struct{}
	devices     map[string]mobileRecord // keyed by SHA256 of a high entropy token
	pairs       map[string]MobilePair
	challenges  map[string]mobileProof
	streams     map[chan struct{}]MobileDevice
	pending     map[MobileDevice]mobileInbox // separate seen IDs per enrollment and negotiated inbox
	changed     chan string
	overflow    chan struct{} // coalesced reconciliation after a full changed queue
}

func NewMobile(s *Service, origin string) (*Mobile, error) {
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.Port() != "8443" || !strings.HasSuffix(u.Hostname(), ".ts.net") || origin != "https://"+u.Host || !mobileField(origin) {
		return nil, errors.New("invalid mobile origin")
	}
	var state mobileState
	found, err := s.Store.GetSetting(mobileSetting, &state)
	if err != nil {
		return nil, err
	}
	if !found {
		state = mobileState{AuthPolicy: MobileScreenLock, Instance: mobileRandom(), Origin: origin, Devices: map[string]mobileRecord{}}
		if err := s.Store.PutSetting(mobileSetting, state); err != nil {
			return nil, err
		}
	}
	if !mobileField(state.Instance) || state.Origin != origin || state.Devices == nil {
		return nil, errors.New("mobile identity or origin mismatch")
	}
	// Never admit pre-mTLS records, even after a restart.
	before := len(state.Devices)
	legacy := state.AuthPolicy == ""
	if legacy {
		state.AuthPolicy = MobileScreenLock
		for hash, r := range state.Devices {
			// Pre-policy clients required a strong biometric at each signature.
			if r.AuthPolicy == "" {
				r.AuthPolicy = MobileBiometric
				state.Devices[hash] = r
			}
		}
	}
	if !validMobilePolicy(state.AuthPolicy) {
		return nil, errors.New("invalid stored mobile auth policy")
	}
	maps.DeleteFunc(state.Devices, func(_ string, r mobileRecord) bool {
		return r.CertHash == "" || r.Expires <= s.now().Unix() || !mobilePolicyAllows(state.AuthPolicy, r.AuthPolicy)
	})
	if legacy || len(state.Devices) != before {
		if err := s.Store.PutSetting(mobileSetting, state); err != nil {
			return nil, err
		}
	}
	return &Mobile{authPolicy: state.AuthPolicy, switchAudit: state.SwitchAudit, disabled: state.Disabled, switched: make(chan struct{}), revoked: make(map[string]chan struct{}), svc: s, origin: origin, instance: state.Instance, devices: state.Devices, pairs: map[string]MobilePair{}, challenges: map[string]mobileProof{}, streams: map[chan struct{}]MobileDevice{}, pending: make(map[MobileDevice]mobileInbox), changed: make(chan string, 128), overflow: make(chan struct{}, 1)}, nil
}
func (m *Mobile) Pair(id Identity) (MobilePair, error) {
	if !mobileHuman(id) {
		return MobilePair{}, forbidden("human identity required")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.svc.now().Unix()
	if m.disabled {
		return MobilePair{}, mobileDisabled
	}
	maps.DeleteFunc(m.pairs, func(_ string, p MobilePair) bool { return p.Expires <= now || strings.EqualFold(p.Login, id.Login) })
	if len(m.pairs) >= 256 {
		return MobilePair{}, mobileLimited
	}
	p := MobilePair{AuthPolicy: m.authPolicy, Origin: m.origin, Instance: m.instance, Login: id.Login, Secret: mobileRandom(), Expires: now + 300}
	m.pairs[mobileHash([]byte(p.Secret))] = MobilePair{AuthPolicy: p.AuthPolicy, Login: id.Login, Expires: p.Expires}
	return p, nil
}
func (m *Mobile) saveLocked(devices map[string]mobileRecord, disabled, restrictOnly bool) error {
	err := m.svc.Store.PutSetting(mobileSetting, mobileState{AuthPolicy: m.authPolicy, Instance: m.instance, Origin: m.origin, Devices: devices, Disabled: disabled, SwitchAudit: m.switchAudit})
	// Failed writes may tighten access in memory but never enable or enroll.
	if err != nil && !restrictOnly {
		return err
	}
	if disabled != m.disabled {
		m.disabled = disabled
		clear(m.pairs)
		clear(m.challenges)
		close(m.switched)
		m.switched = make(chan struct{})
	}
	m.devices = devices
	m.closeInvalidLocked()
	return err
}
func (m *Mobile) Enroll(id Identity, secret, publicKey, signature, transportKey, transportSignature string) (MobileEnrollment, error) {
	return m.EnrollWithRenewal(id, secret, publicKey, signature, transportKey, transportSignature, false)
}

// EnrollWithRenewal keeps the v3 proof and pairing lifetime unchanged. Only
// the private HTTP handler's exact capability header selects the longer TTL.
func (m *Mobile) EnrollWithRenewal(id Identity, secret, publicKey, signature, transportKey, transportSignature string, renewal bool) (MobileEnrollment, error) {
	var empty MobileEnrollment
	if len(secret) != 43 {
		return empty, mobileUnauthorized
	}
	hash := mobileHash([]byte(secret))
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.svc.now().Unix()
	p, ok := m.pairs[hash]
	if m.disabled {
		return empty, mobileDisabled
	}
	if !ok || p.Expires <= now || p.AuthPolicy != m.authPolicy {
		return empty, mobileUnauthorized
	}
	if p.attempts >= 10 {
		return empty, mobileLimited
	}
	p.attempts++
	m.pairs[hash] = p
	if !mobileHuman(id) || !strings.EqualFold(id.Login, p.Login) {
		return empty, forbidden("human identity mismatch")
	}
	fields := enrollmentFields(m.origin, m.instance, p.Login, secret, publicKey, transportKey, p.AuthPolicy)
	if publicKey == transportKey || !mobileVerify(publicKey, signature, fields...) || !mobileVerify(transportKey, transportSignature, fields...) {
		return empty, forbidden("invalid signature")
	}
	devices := maps.Clone(m.devices)
	maps.DeleteFunc(devices, func(_ string, d mobileRecord) bool { return d.Expires <= now })
	count := 0
	for _, d := range devices {
		if strings.EqualFold(d.Login, p.Login) {
			count++
		}
	}
	if count >= 8 || len(devices) >= 1024 {
		return empty, mobileLimited
	}
	ttl := int64(86400)
	if renewal {
		ttl = mobileRenewalTTL
	}
	e := MobileEnrollment{Instance: m.instance, Login: p.Login, Enrollment: mobileRandom(), Token: mobileRandom(), Expires: now + ttl}
	der, err := issueClientCert(transportKey, now, e.Expires)
	if err != nil {
		return empty, err
	}
	e.ClientCert = mobileEncoding.EncodeToString(der)
	devices[mobileHash([]byte(e.Token))] = mobileRecord{AuthPolicy: p.AuthPolicy, ID: e.Enrollment, Login: e.Login, PublicKey: publicKey, Expires: e.Expires, CertHash: mobileHash(der), Node: id.DeviceID, Name: id.DeviceName}
	if err := m.saveLocked(devices, false, false); err != nil {
		return empty, err
	}
	delete(m.pairs, hash)
	return e, nil
}
func (m *Mobile) Devices(login string) []MobileDevice {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []MobileDevice{}
	for _, r := range m.devices {
		if strings.EqualFold(r.Login, login) && r.Expires > m.svc.now().Unix() {
			out = append(out, MobileDevice{ID: r.ID, Expires: r.Expires, Node: r.Node, Name: r.Name})
		}
	}
	return out
}
func (m *Mobile) Revoke(login, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for hash, r := range m.devices {
		if r.ID == id && strings.EqualFold(r.Login, login) {
			devices := maps.Clone(m.devices)
			delete(devices, hash)
			return m.saveLocked(devices, m.disabled, true)
		}
	}
	return notFound("device not found")
}
func (m *Mobile) Authenticate(token string, certDER []byte) (MobileDevice, error) {
	if len(token) != 43 || len(certDER) == 0 {
		return MobileDevice{}, mobileUnauthorized
	}
	hash := mobileHash([]byte(token))
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.devices[hash]
	if m.disabled {
		return MobileDevice{}, mobileDisabled
	}
	pin := mobileHash(certDER)
	expires := r.certExpiry(pin)
	cert, err := x509.ParseCertificate(certDER)
	now := m.svc.now()
	if !ok || !mobilePolicyAllows(m.authPolicy, r.AuthPolicy) || expires <= now.Unix() || err != nil || now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) || cert.NotAfter.Unix() != expires {
		return MobileDevice{}, mobileUnauthorized
	}
	if m.revoked[hash] == nil {
		m.revoked[hash] = make(chan struct{})
	}
	return MobileDevice{ID: r.ID, Expires: expires, tokenHash: hash, certHash: pin, revoked: m.revoked[hash]}, nil
}
func (m *Mobile) activeLocked(d MobileDevice) bool {
	r, ok := m.devices[d.tokenHash]
	return !m.disabled && d.revoked != nil && d.revoked == m.revoked[d.tokenHash] && ok && mobilePolicyAllows(m.authPolicy, r.AuthPolicy) && d.certHash != "" && r.certExpiry(d.certHash) == d.Expires && r.ID == d.ID && d.Expires > m.svc.now().Unix()
}
func (m *Mobile) record(d MobileDevice) (mobileRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.activeLocked(d) {
		return mobileRecord{}, m.inactiveLocked(d)
	}
	return m.devices[d.tokenHash], nil
}
func (r mobileRecord) actor() Identity { return Identity{Login: r.Login, Via: ViaMobile} }

// Fanout preserves Slack delivery. The mobile callback only queues IDs;
// authorization, network calls and stream management run outside Service.mu.
type Fanout []Notifier

func (f Fanout) RequestChanged(r *AccessRequest, e Event) {
	for _, n := range f {
		if n != nil {
			n.RequestChanged(r, e)
		}
	}
}
func (f Fanout) pendingChanged(id string) {
	for _, n := range f {
		if p, ok := n.(pendingNotifier); ok {
			p.pendingChanged(id)
		}
	}
}

func (m *Mobile) RequestChanged(r *AccessRequest, _ Event) { m.pendingChanged(r.ID) }

func (m *Mobile) pendingChanged(id string) {
	select {
	case m.changed <- id:
	default:
		// Never block a service mutation. A separate wakeup cannot get lost
		// even if Run has drained changed since we observed it full.
		select {
		case m.overflow <- struct{}{}:
		default:
		}
	}
}

// Refresh delivery preferences on connected phones, even with an empty inbox.
func (m *Mobile) RefreshNotifications() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for ch := range m.streams {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

const mobilePendingLimit = 512

// Subscribe seeds even when a client connects after the original submission.
// Clients also sync after connecting to cover the snapshot/registration gap.
func (m *Mobile) Subscribe(d MobileDevice) (<-chan struct{}, func(), error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := m.List(ctx, d); err != nil {
		return nil, nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.activeLocked(d) {
		return nil, nil, m.inactiveLocked(d)
	}
	ch := make(chan struct{}, 1)
	m.streams[ch] = d
	return ch, func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		if _, ok := m.streams[ch]; ok {
			delete(m.streams, ch)
			close(ch)
		}
	}, nil
}
func (m *Mobile) closeInvalidLocked() {
	now := m.svc.now().Unix()
	for hash, ch := range m.revoked {
		if m.disabled || m.devices[hash].Expires <= now {
			close(ch)
			delete(m.revoked, hash)
		}
	}
	maps.DeleteFunc(m.pending, func(d MobileDevice, _ mobileInbox) bool { return !m.activeLocked(d) })
	for ch, d := range m.streams {
		if !m.activeLocked(d) {
			delete(m.streams, ch)
			close(ch)
		}
	}
}

// Commit only a fresh, authorized stream snapshot. HTTP reads do not
// acknowledge peer streams, and revocation may have ended this enrollment.
func (m *Mobile) notifyInbox(d MobileDevice, next mobileInbox) {
	m.notifyInboxChanged(d, next, false)
}

func (m *Mobile) notifyInboxChanged(d MobileDevice, next mobileInbox, historyChanged bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.activeLocked(d) {
		return
	}
	seen, ok := m.pending[d]
	if !ok || (seen.digest == next.digest && !historyChanged) {
		return
	}
	m.pending[d] = next
	m.hintLocked(d)
}

func (m *Mobile) hintLocked(d MobileDevice) {
	for ch, subscriber := range m.streams {
		if subscriber == d {
			select {
			case ch <- struct{}{}:
			default:
			}
		}
	}
}

func (m *Mobile) Run(ctx context.Context) {
	// External group memberships and failed resolver lookups have no request
	// event. Use one coalesced tick for all streams, not one poll per phone.
	refresh := time.NewTicker(time.Minute)
	defer refresh.Stop()
	m.run(ctx, refresh.C)
}

func (m *Mobile) run(ctx context.Context, refresh <-chan time.Time) {
	// Hold just one bounded batch across owner-lookup failures. While
	// backing off, further events coalesce in the normal queue/overflow slot.
	var sweep mobileSweep
	var retry <-chan time.Time
	var ids map[string]bool
	var reconcile bool
	delay := time.Second
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	defer func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		for ch := range m.streams {
			delete(m.streams, ch)
			close(ch)
		}
	}()
	for {
		changed, overflow := m.changed, m.overflow
		if retry != nil {
			changed, overflow = nil, nil
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.mu.Lock()
			m.closeInvalidLocked()
			m.mu.Unlock()
			continue
		case <-refresh:
			// Do not bypass outage backoff or starve queued request events.
			if retry == nil {
				m.recheckPage(ctx, &sweep)
			}
			continue
		case id := <-changed:
			ids = map[string]bool{id: true}
		case <-overflow:
			ids = make(map[string]bool)
			reconcile = true
		case <-retry:
		}
		if retry == nil {
			for n := len(m.changed); n > 0; n-- {
				ids[<-m.changed] = true
			}
			select {
			case <-m.overflow:
				reconcile = true
			default:
			}
		}
		if !m.fanout(ctx, ids, reconcile) {
			retry = time.After(delay)
			delay = min(2*delay, 30*time.Second)
			continue
		}
		retry, ids, reconcile, delay = nil, nil, false, time.Second
	}
}

// Retry on owner or pending-index lookup failure. No hints are sent without
// a fresh membership check, including during reconciliation.
func (m *Mobile) fanout(ctx context.Context, ids map[string]bool, reconcile bool) bool {
	return m.fanoutSeen(ctx, ids, reconcile, false)
}

func (m *Mobile) fanoutSeen(ctx context.Context, ids map[string]bool, reconcile, recheckSeen bool) bool {
	m.mu.Lock()
	active := make(map[MobileDevice]bool)
	for _, d := range m.streams {
		active[d] = true
	}
	m.mu.Unlock()
	if len(active) == 0 {
		return true
	}
	owners, err := m.svc.DeviceOwners(ctx)
	if err != nil {
		return false
	}
	var scans []mobileInboxScan
	for d := range active {
		if ctx.Err() != nil {
			return false
		}
		rec, err := m.record(d)
		if err != nil || !owners[strings.ToLower(rec.Login)] {
			continue
		}
		m.mu.Lock()
		seen, seeded := m.pending[d]
		full := reconcile || len(seen.versions) == mobilePendingLimit
		if !full {
			seen.versions = maps.Clone(seen.versions)
		}
		m.mu.Unlock()
		if !seeded { // revoked after record lookup
			continue
		}
		// Lifecycle hints also refresh visible history, even when a request
		// was never in this device's actionable inbox. Do this independently
		// of the pending digest, after the fresh owner/role checks.
		historyChanged := m.historyChanged(ctx, rec.actor(), ids)
		if reconcile && !historyChanged {
			// Overflow can drop the terminal ID itself. Reconcile visible
			// history too, without broadcasting to unrelated enrollments or
			// retaining any history content between passes.
			history, err := m.History(ctx, d)
			if err != nil {
				if MobileStatus(err) >= 500 {
					return false
				}
				continue
			}
			historyChanged = len(history.Requests) > 0 || history.Truncated
		}
		if full {
			scans = append(scans, mobileInboxScan{device: d, actor: rec.actor(), next: newMobileInbox(), historyChanged: historyChanged})
			continue
		}
		batch := ids
		if recheckSeen {
			batch = maps.Clone(ids)
			if batch == nil {
				batch = make(map[string]bool)
			}
			// Pending-index pages cannot contain a request that resolved
			// while its event was dropped. Revisit the bounded seen set too.
			for id := range seen.versions {
				batch[id] = true
			}
		}
		for id := range batch {
			seen.remove(id)
		}
		for id := range batch {
			if ctx.Err() != nil {
				return false
			}
			if v, err := m.review(ctx, rec.actor(), id, d.OwnCancel); err == nil {
				seen.add(v)
			}
		}
		if ctx.Err() != nil {
			return false
		}
		m.notifyInboxChanged(d, seen, historyChanged)
	}
	if len(scans) > 0 {
		if err := m.reconcilePending(ctx, scans); err != nil || ctx.Err() != nil {
			return false
		}
		for _, scan := range scans {
			m.notifyInboxChanged(scan.device, scan.next, scan.historyChanged)
		}
	}
	return true
}
