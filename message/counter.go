package message

import (
	"crypto/rand"
	"encoding/binary"
	"io"
)

// Counter generates outgoing message counters (4.6.1, 4.6.6). It is not safe
// for concurrent use; the node's loop owns it.
type Counter struct {
	value    uint32
	rollover bool
	done     bool
}

// NewGlobalCounter returns a counter that rolls over, for the Global
// Unencrypted and Global Group Encrypted counters (Table 16). r supplies the
// random initial value (4.6.1.1); nil means crypto/rand.
func NewGlobalCounter(r io.Reader) (*Counter, error) { return newCounter(r, true) }

// NewSessionCounter returns a Secure Session Message Counter (4.6.2), which
// never wraps: after 0xFFFFFFFF, Next returns ErrCounterExhausted.
func NewSessionCounter(r io.Reader) (*Counter, error) { return newCounter(r, false) }

func newCounter(r io.Reader, rollover bool) (*Counter, error) {
	if r == nil {
		r = rand.Reader
	}
	var b [4]byte
	if _, err := io.ReadFull(r, b[:]); err != nil {
		return nil, err
	}
	// Crypto_DRBG(len = 28) + 1: a value in [1, 2^28].
	v := binary.LittleEndian.Uint32(b[:])&(1<<28-1) + 1
	return &Counter{value: v, rollover: rollover}, nil
}

// Value returns the current counter, i.e. the last one Next returned.
func (c *Counter) Value() uint32 { return c.value }

// Next increments the counter and returns the new value for an outgoing message (4.6.6 steps 1-2).
func (c *Counter) Next() (uint32, error) {
	if c.done || (!c.rollover && c.value == 0xFFFFFFFF) {
		c.done = true
		return 0, ErrCounterExhausted
	}
	c.value++
	return c.value, nil
}
