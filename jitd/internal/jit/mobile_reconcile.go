package jit

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"time"
)

// Retain only bounded change detectors, not review contents. SQL scans and
// client lists use different orders. XOR of the per-ID fingerprints lets
// either seed the same snapshot and lets a request event replace one item.
// This is only for hint deduplication, never for authorization or signatures.
type mobileInbox struct {
	versions map[string][sha256.Size]byte
	digest   [sha256.Size]byte
}

func newMobileInbox() mobileInbox { return mobileInbox{versions: make(map[string][sha256.Size]byte)} }
func (in *mobileInbox) toggle(sum [sha256.Size]byte) {
	for i, b := range sum {
		in.digest[i] ^= b
	}
}
func (in *mobileInbox) remove(id string) {
	if old, ok := in.versions[id]; ok {
		in.toggle(old)
		delete(in.versions, id)
	}
}
func (in *mobileInbox) add(v MobileReview) {
	// Include dynamic vote counts and permitted actions, not just the stored
	// terms version. Each visible ID occurs once in a list or pending scan.
	b, _ := json.Marshal(v)
	sum := sha256.Sum256(b)
	in.toggle(sum)
	if len(in.versions) < mobilePendingLimit {
		in.versions[v.ID] = sum
	}
}

type mobileInboxScan struct {
	device         MobileDevice
	actor          Identity
	next           mobileInbox
	historyChanged bool
}

const mobilePageSize = 128

// Use the requests_status index (status, rowid) to walk pending candidates
// once, in bounded pages. The store has one SQL connection: close rows before
// any eligibility checks or other calls back into the service.
func (s *Store) mobilePendingPage(ctx context.Context, after, through int64) ([]string, int64, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT rowid, id FROM requests WHERE status = ? AND rowid > ? AND rowid <= ? ORDER BY rowid LIMIT ?`, StatusPending, after, through, mobilePageSize)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&after, &id); err != nil {
			return nil, 0, err
		}
		ids = append(ids, id)
	}
	return ids, after, rows.Err()
}

// Freeze a high-water mark for each sweep. A steady stream of new requests
// must not prevent the cursor from returning to older pending requests.
type mobileSweep struct{ after, through int64 }

func (s *Store) mobileHighWater(ctx context.Context) (int64, error) {
	var last int64
	err := s.db.QueryRowContext(ctx, `SELECT coalesce(max(rowid),0) FROM requests`).Scan(&last)
	return last, err
}

// Revisit a bounded page per tick. The cursor wraps, so a failed group
// lookup or a membership change needs no later lifecycle event to recover.
// No owner lookup with an empty queue, and no work for disconnected clients.
func (m *Mobile) recheckPage(ctx context.Context, sweep *mobileSweep) {
	m.mu.Lock()
	connected := len(m.streams) > 0
	m.mu.Unlock()
	if !connected {
		*sweep = mobileSweep{}
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if sweep.after == 0 {
		last, err := m.svc.Store.mobileHighWater(ctx)
		if err != nil || last == 0 {
			return
		}
		sweep.through = last
	}
	ids, next, err := m.svc.Store.mobilePendingPage(ctx, sweep.after, sweep.through)
	if err != nil {
		return
	}
	batch := make(map[string]bool, len(ids))
	for _, id := range ids {
		batch[id] = true
	}
	// Even an empty pending page must clear formerly visible resolved
	// requests. fanoutSeen bounds that extra work to each device's seen IDs.
	if !m.fanoutSeen(ctx, batch, false, true) {
		return
	}
	if len(ids) < mobilePageSize || next >= sweep.through {
		*sweep = mobileSweep{}
	} else {
		sweep.after = next
	}
}

func (m *Mobile) reconcilePending(ctx context.Context, scans []mobileInboxScan) error {
	// Bound this pass even if submissions keep arriving. Later submissions
	// enqueue their own change or another coalesced overflow marker.
	var cursor int64
	through, err := m.svc.Store.mobileHighWater(ctx)
	if err != nil {
		return err
	}
	for cursor < through {
		ids, next, err := m.svc.Store.mobilePendingPage(ctx, cursor, through)
		if err != nil || len(ids) == 0 {
			return err
		}
		cursor = next
		for i := range scans {
			scan := &scans[i]
			for _, id := range ids {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				// The pending index supplies candidates only. Re-render even previously
				// visible requests: membership can change votes and allowed actions.
				if v, err := m.review(ctx, scan.actor, id, scan.device.OwnCancel); err == nil {
					scan.next.add(v)
				}
			}
		}
	}
	return nil
}
