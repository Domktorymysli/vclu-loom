package exchange

import (
	"math/big"
	"time"
)

// MRP constants of spec 4.12.8 (Table 22).
const (
	DefaultMaxTransmissions = 5                      // MRP_MAX_TRANSMISSIONS
	StandaloneAckTimeout    = 200 * time.Millisecond // MRP_STANDALONE_ACK_TIMEOUT
	backoffThreshold        = 1                      // MRP_BACKOFF_THRESHOLD
	// MRP_BACKOFF_BASE 1.6, MRP_BACKOFF_MARGIN 1.1 and MRP_BACKOFF_JITTER 0.25
	// are the fractions 16/10, 11/10 and 1/4 in Backoff.
	maxBackoffExponent = 4 // as connectedhomeip; unreachable with 5 transmissions
)

// SessionParams are a peer's session parameters used by MRP (4.13.1, Table 23).
type SessionParams struct {
	IdleInterval    time.Duration // SESSION_IDLE_INTERVAL
	ActiveInterval  time.Duration // SESSION_ACTIVE_INTERVAL
	ActiveThreshold time.Duration // SESSION_ACTIVE_THRESHOLD
}

// DefaultSessionParams returns the defaults of Table 23.
func DefaultSessionParams() SessionParams {
	return SessionParams{IdleInterval: 500 * time.Millisecond, ActiveInterval: 300 * time.Millisecond, ActiveThreshold: 4 * time.Second}
}

// Backoff is mrpBackoffTime of 4.12.2.1 for base interval i (before the
// margin), n send attempts before the current one, and random(0,1) given as
// jitter/65536. Exact rational arithmetic, truncated to nanoseconds.
func Backoff(i time.Duration, n int, jitter uint16) time.Duration {
	e := n - backoffThreshold
	if e < 0 {
		e = 0
	}
	if e > maxBackoffExponent {
		e = maxBackoffExponent
	}
	// i * 11/10 * (16/10)^e * (1 + jitter/65536 * 1/4)
	num := big.NewInt(int64(i))
	num.Mul(num, big.NewInt(11))
	den := big.NewInt(10)
	for range e {
		num.Mul(num, big.NewInt(16))
		den.Mul(den, big.NewInt(10))
	}
	num.Mul(num, big.NewInt(4*65536+int64(jitter)))
	den.Mul(den, big.NewInt(4*65536))
	num.Quo(num, den)
	if !num.IsInt64() {
		return time.Duration(1<<63 - 1)
	}
	return time.Duration(num.Int64())
}
