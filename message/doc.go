// Package message implements the Matter message layer below sessions and
// exchanges (Matter Core Specification 1.6.1): the message and protocol
// headers (4.4), message counters and duplicate detection (4.6), message
// security (4.8) and privacy obfuscation (4.9). Its counterpart in matter.js
// is protocol/src/codec; CONFORMANCE.md lists the official tests it passes.
//
// Decoders never panic and return ErrMalformed or ErrVersion on bad input.
package message

import "errors"

var (
	// ErrMalformed is returned for messages that do not follow spec 4.4.
	ErrMalformed = errors.New("message: malformed")
	// ErrVersion is returned for a reserved Message Flags version (4.4.1.1).
	ErrVersion = errors.New("message: unsupported version")
	// ErrDuplicate is returned for a counter the reception state has seen or rejects (4.6.5).
	ErrDuplicate = errors.New("message: duplicate message counter")
	// ErrCounterExhausted is returned when a secure session counter would wrap (4.6.2).
	ErrCounterExhausted = errors.New("message: session message counter exhausted")
)
