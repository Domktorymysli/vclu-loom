package client

import (
	"fmt"
	"time"

	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/session"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

// MaxTimedTimeout is the largest Timed Request timeout (a uint16 of milliseconds, 10.7.8).
const MaxTimedTimeout = 65535 * time.Millisecond

// Command is one command to invoke.
type Command struct {
	Endpoint         uint16
	Cluster, Command uint32
	// Fields are the command's fields; nil sends an empty structure.
	Fields im.Encoder
	// Timed, when not 0, sends a Timed Request with this timeout first (8.7).
	Timed time.Duration
}

// InvokeResult is the device's answer to one command: its response command or SUCCESS.
type InvokeResult struct {
	Path im.CommandPath
	// Fields are the response's fields as one anonymous element; nil for a plain SUCCESS.
	Fields []byte
}

// Decode decodes the response fields into v.
func (r InvokeResult) Decode(v interface{ DecodeTLV(*tlv.Reader) error }) error {
	if r.Fields == nil {
		return fmt.Errorf("%w: no response fields", ErrMalformed)
	}
	rd := tlv.NewReader(r.Fields)
	if err := rd.Next(); err != nil {
		return fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	if err := v.DecodeTLV(rd); err != nil {
		return fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	return nil
}

func encodeElement(v im.Encoder) ([]byte, error) {
	w := tlv.NewWriter()
	if v == nil {
		w.StartStruct(tlv.Anonymous())
		w.End()
	} else if err := v.EncodeTLV(w, tlv.Anonymous()); err != nil {
		return nil, err
	}
	return w.Bytes()
}

// timedThen runs a Timed Request on t and calls next after its SUCCESS (8.7.2).
func (t *txn) timedThen(timeout time.Duration, next func(), handle func(op uint8, p []byte)) error {
	if timeout > MaxTimedTimeout || timeout < time.Millisecond {
		return fmt.Errorf("client: timed timeout %v out of range", timeout)
	}
	b, _ := im.TimedRequest{Timeout: uint16(timeout / time.Millisecond)}.Encode()
	t.handle = func(op uint8, p []byte) {
		if op != im.OpStatusResponse {
			t.fail(fmt.Errorf("%w: opcode %#x after a Timed Request", ErrMalformed, op), false)
			return
		}
		sr, err := im.DecodeStatusResponse(p)
		if err != nil {
			t.fail(fmt.Errorf("%w: %w", ErrMalformed, err), false)
			return
		}
		if sr.Status != im.Success {
			t.finish(sr.Status)
			return
		}
		t.handle = handle
		next()
	}
	return t.send(im.OpTimedRequest, b)
}

// Invoke sends one command on s (8.8) and calls done with the response or an error: an
// im.Status (or im.ClusterStatus) error for a status other than SUCCESS.
func (e *Engine) Invoke(s *session.Secure, c Command, done func(InvokeResult, error)) (cancel func(), err error) {
	fields, err := encodeElement(c.Fields)
	if err != nil {
		return nil, err
	}
	path := im.Concrete(c.Endpoint, c.Cluster, c.Command)
	payload, err := im.InvokeRequest{TimedRequest: c.Timed > 0,
		InvokeRequests: []im.CommandData{{Path: path, Fields: fields}}}.Encode()
	if err != nil {
		return nil, err
	}
	var t *txn
	var result *invokeOutcome
	handle := func(op uint8, p []byte) {
		switch op {
		case im.OpInvokeResponse:
			resp, err := im.DecodeInvokeResponse(p)
			if err != nil {
				t.fail(fmt.Errorf("%w: %w", ErrMalformed, err), false)
				return
			}
			for _, ib := range resp.InvokeResponses {
				r, err := invokeResult(ib, path)
				if err != nil {
					t.fail(err, resp.SuppressResponse)
					return
				}
				if result != nil {
					t.fail(fmt.Errorf("%w: two responses to one command", ErrMalformed), resp.SuppressResponse)
					return
				}
				result = r
			}
			if resp.MoreChunked {
				t.status(im.Success) // the next chunk follows (8.8.3)
				return
			}
			if result == nil {
				t.finish(fmt.Errorf("%w: no response to the command", ErrMalformed))
				return
			}
			t.finish(nil)
			if st := result.statusErr; st != nil {
				done(InvokeResult{}, st)
				return
			}
			done(result.InvokeResult, nil)
		case im.OpStatusResponse:
			t.finish(statusError(p))
		default:
			t.fail(fmt.Errorf("%w: opcode %#x in an invoke", ErrMalformed, op), false)
		}
	}
	t, err = e.start(s, handle, func(err error) {
		if err != nil {
			done(InvokeResult{}, err)
		}
	})
	if err != nil {
		return nil, err
	}
	send := func() {
		if err := t.send(im.OpInvokeRequest, payload); err != nil {
			t.finish(err)
		}
	}
	if c.Timed > 0 {
		err = t.timedThen(c.Timed, send, handle)
	} else {
		err = t.send(im.OpInvokeRequest, payload)
	}
	if err != nil {
		t.cancel()
		return nil, err
	}
	return t.cancel, nil
}

type invokeOutcome struct {
	InvokeResult
	statusErr error
}

// invokeResult checks one InvokeResponseIB against the request path.
func invokeResult(ib im.InvokeResponseIB, req im.CommandPath) (*invokeOutcome, error) {
	same := func(p im.CommandPath) bool {
		ep, ok1 := p.Endpoint.Get()
		cl, ok2 := p.Cluster.Get()
		rep, _ := req.Endpoint.Get()
		rcl, _ := req.Cluster.Get()
		return ok1 && ok2 && ep == rep && cl == rcl
	}
	switch {
	case ib.Command != nil:
		if !same(ib.Command.Path) || !ib.Command.Path.Command.Present() {
			return nil, fmt.Errorf("%w: response for another path", ErrMalformed)
		}
		f := ib.Command.Fields
		if f == nil {
			f, _ = encodeElement(nil)
		}
		return &invokeOutcome{InvokeResult: InvokeResult{Path: ib.Command.Path, Fields: f}}, nil
	case ib.Status != nil:
		if !same(ib.Status.Path) {
			return nil, fmt.Errorf("%w: status for another path", ErrMalformed)
		}
		o := &invokeOutcome{InvokeResult: InvokeResult{Path: ib.Status.Path}}
		if ib.Status.Status.Status != im.Success {
			o.statusErr = ib.Status.Status.Err()
		}
		return o, nil
	}
	return nil, fmt.Errorf("%w: empty invoke response", ErrMalformed)
}
