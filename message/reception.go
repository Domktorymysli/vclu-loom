package message

// WindowSize is MSG_COUNTER_WINDOW_SIZE (Table 20).
const WindowSize = 32

// Reception is the message reception state for one peer and key (4.6.5.1):
// the largest counter seen and a bitmap of the WindowSize counters before it,
// bit i standing for max-1-i. Check only reads; Commit records a counter the
// caller has accepted (after the MIC verified, for encrypted messages).
type Reception struct {
	max    uint32
	bitmap uint32
}

// NewReception initialises the state per 4.6.5.4: the bitmap is all ones, so
// only counters above max are accepted.
func NewReception(max uint32) Reception { return Reception{max: max, bitmap: ^uint32(0)} }

// TrustFirst initialises the state from the first counter of an unsynchronised
// peer with a cleared bitmap (trust-first, 4.18.4 step 3.b.i).
func TrustFirst(counter uint32) Reception { return Reception{max: counter} }

// Max returns max_message_counter.
func (r *Reception) Max() uint32 { return r.max }

type position int

const (
	before position = iota
	inWindow
	atMax
	future
)

// classify places c relative to max; rollover selects the half-space rule of 4.6.5.2.2.
func (r *Reception) classify(c uint32, rollover bool) position {
	if rollover {
		if d := c - r.max; d >= 1 && d <= 1<<31-1 {
			return future
		}
	} else if c > r.max {
		return future
	}
	if c == r.max {
		return atMax
	}
	if r.max-c <= WindowSize {
		return inWindow
	}
	return before
}

func (r *Reception) seen(c uint32) bool { return r.bitmap&(1<<(r.max-c-1)) != 0 }

func (r *Reception) checkEncrypted(c uint32, rollover bool) error {
	switch r.classify(c, rollover) {
	case future:
		return nil
	case inWindow:
		if !r.seen(c) {
			return nil
		}
	}
	return ErrDuplicate
}

// CheckUnicast applies 4.6.5.2.1 (Secure Unicast Session, no rollover).
func (r *Reception) CheckUnicast(c uint32) error { return r.checkEncrypted(c, false) }

// CheckGroup applies 4.6.5.2.2 (Group Session, rollover).
func (r *Reception) CheckGroup(c uint32) error { return r.checkEncrypted(c, true) }

// CheckUnencrypted applies 4.6.5.3: only max and set bits are duplicates.
func (r *Reception) CheckUnencrypted(c uint32) error {
	switch r.classify(c, true) {
	case atMax:
		return ErrDuplicate
	case inWindow:
		if r.seen(c) {
			return ErrDuplicate
		}
	}
	return nil
}

// CommitUnicast records an accepted unicast counter; one behind the window is ignored.
func (r *Reception) CommitUnicast(c uint32) { r.commit(c, false, false) }

// CommitGroup records an accepted group counter; one behind the window is ignored.
func (r *Reception) CommitGroup(c uint32) { r.commit(c, true, false) }

// CommitUnencrypted records an accepted unencrypted counter; one behind the
// window becomes the new max (a rebooted peer, 4.6.5.3).
func (r *Reception) CommitUnencrypted(c uint32) { r.commit(c, true, true) }

// commit records c; rollback lets a counter behind the window become the new max.
func (r *Reception) commit(c uint32, rollover, rollback bool) {
	switch pos := r.classify(c, rollover); {
	case pos == before && !rollback, pos == atMax:
	case pos == inWindow:
		r.bitmap |= 1 << (r.max - c - 1)
	default:
		shift := c - r.max
		r.max = c
		if shift > WindowSize {
			r.bitmap = 0
		} else {
			// The old max becomes bit shift-1 (a Go shift by 32 yields 0).
			r.bitmap = r.bitmap<<shift | 1<<(shift-1)
		}
	}
}
