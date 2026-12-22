package jit

import "context"

// An overflow scan retains at most the bounded seen set, queued deltas and
// mobilePendingLimit additions per connected enrollment, not an inbox payload.
type mobileInboxScan struct {
	device        MobileDevice
	actor         Identity
	seen, changes map[string]bool
	added         int
}

// Use the requests_status index (status, rowid) to walk pending candidates
// once, in bounded pages. The store has one SQL connection: close rows before
// any eligibility checks or other calls back into the service.
func (s *Store) mobilePendingPage(ctx context.Context, after, through int64) ([]string, int64, error) {
	const pageSize = 128
	rows, err := s.db.QueryContext(ctx, `SELECT rowid, id FROM requests WHERE status = ? AND rowid > ? AND rowid <= ? ORDER BY rowid LIMIT ?`, StatusPending, after, through, pageSize)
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

func (m *Mobile) reconcilePending(ctx context.Context, scans []mobileInboxScan) error {
	// Bound this pass even if submissions keep arriving. Later submissions
	// enqueue their own change or another coalesced overflow marker.
	var cursor, through int64
	if err := m.svc.Store.db.QueryRowContext(ctx, `SELECT coalesce(max(rowid),0) FROM requests`).Scan(&through); err != nil {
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
				if scan.added >= mobilePendingLimit {
					break
				}
				if _, checked := scan.changes[id]; checked || scan.seen[id] {
					continue
				}
				// The index only supplies candidates. Require the same fresh review
				// as normal fanout; never signal unrelated or unchanged items.
				if _, err := m.review(ctx, scan.actor, id, scan.device.OwnCancel); err == nil {
					scan.changes[id] = true
					scan.added++
				}
			}
		}
	}
	return nil
}
