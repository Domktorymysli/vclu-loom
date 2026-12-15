package fabric

import (
	"encoding/binary"
	"errors"
	"time"

	"github.com/Domktorymysli/vclu-loom/cert"
	"github.com/Domktorymysli/vclu-loom/storage"
)

// LastKnownGood returns the Last Known Good UTC Time (3.5.6.1); zero when there is none.
func (t *Table) LastKnownGood() time.Time {
	if t.lkgt == 0 {
		return time.Time{}
	}
	return cert.EpochTime(t.lkgt)
}

// SetLastKnownGood sets Last Known Good Time from a trusted source. It may go backwards, but
// not before the build time or the latest not-before of any installed certificate (3.5.6.1).
func (t *Table) SetLastKnownGood(v time.Time) error {
	s, ok := cert.ToEpoch(v)
	if !ok || s < t.build {
		return ErrTime
	}
	for _, f := range t.fabrics {
		if s < notBefore(f) {
			return ErrTime
		}
	}
	return t.storeLKGT(s)
}

// VerifyOptions is the validation context for peer and own chains (3.5.6): a trusted current
// time when cfg.Now has one, else Last Known Good Time, which can only show expiry. The default
// policy, cert.LastKnownGoodPolicy, rejects not-yet-valid and expired at a trusted time and
// expired at Last Known Good Time.
func (t *Table) VerifyOptions() cert.VerifyOptions {
	o := cert.VerifyOptions{LastKnownGood: t.LastKnownGood(), Policy: t.cfg.Policy}
	if t.cfg.Now != nil {
		if now, ok := t.cfg.Now(); ok {
			o.Now = now
		}
	}
	if o.Policy == nil {
		o.Policy = cert.LastKnownGoodPolicy
	}
	return o
}

// raiseLKGT moves Last Known Good Time forward to s, never back.
func (t *Table) raiseLKGT(s uint32) error {
	if s <= t.lkgt {
		return nil
	}
	return t.storeLKGT(s)
}

func (t *Table) storeLKGT(s uint32) error {
	if err := t.cfg.Store.Set(keyLKGT, binary.LittleEndian.AppendUint32(nil, s)); err != nil {
		return err
	}
	t.lkgt = s
	return nil
}

// loadLKGT reads the stored time; a missing or older one starts at the build time (3.5.6.1).
func (t *Table) loadLKGT() error {
	b, err := t.cfg.Store.Get(keyLKGT)
	switch {
	case errors.Is(err, storage.ErrNotFound):
	case err != nil:
		return err
	case len(b) != 4:
		return ErrCorrupt
	default:
		t.lkgt = binary.LittleEndian.Uint32(b)
	}
	if t.build > t.lkgt || errors.Is(err, storage.ErrNotFound) && t.build != 0 {
		return t.storeLKGT(max(t.build, t.lkgt))
	}
	return nil
}
