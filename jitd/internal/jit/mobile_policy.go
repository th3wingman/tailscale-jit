package jit

import "maps"

// Android enforces per-use authentication on its signing key. These values
// bind the app's selected mode at enrollment; they are not hardware attestation.
const (
	MobileScreenLock = "screen_lock"
	MobileBiometric  = "biometric"
)

func validMobilePolicy(policy string) bool {
	return policy == MobileScreenLock || policy == MobileBiometric
}

func mobilePolicyAllows(policy, enrolled string) bool {
	return validMobilePolicy(policy) && validMobilePolicy(enrolled) && (policy == MobileScreenLock || enrolled == MobileBiometric)
}

func enrollmentFields(origin, instance, login, secret, publicKey, transportKey, policy string) []string {
	return []string{"jit-enroll-v3", origin, instance, login, secret, publicKey, transportKey, policy}
}

func (m *Mobile) AuthPolicy() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.authPolicy
}

// SetAuthPolicy is called by the private admin handler. Serialize with Pair,
// Enroll and the final decision check; persist revocations with the policy.
func (m *Mobile) SetAuthPolicy(actor Identity, policy string) error {
	if !mobileHuman(actor) {
		return forbidden("human identity required")
	}
	if !validMobilePolicy(policy) {
		return badRequest("invalid mobile authentication policy")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.authPolicy == policy {
		// Allow explicit retries after a failed write without invalidating fresh codes.
		return m.saveLocked(m.devices, m.disabled, false)
	}
	devices := m.devices
	if policy == MobileBiometric {
		devices = maps.Clone(m.devices)
		maps.DeleteFunc(devices, func(_ string, d mobileRecord) bool { return d.AuthPolicy != MobileBiometric })
	}
	previous, audit := m.authPolicy, m.switchAudit
	m.authPolicy = policy
	m.appendSwitchEvent(actor, m.disabled, policy)
	// A failed tightening still revokes immediately in memory. Never relax
	// the active policy unless the settings write has succeeded.
	err := m.saveLocked(devices, m.disabled, policy == MobileBiometric)
	if err != nil && policy != MobileBiometric {
		m.authPolicy, m.switchAudit = previous, audit
		return err
	}
	clear(m.pairs)
	clear(m.challenges)
	return err
}
