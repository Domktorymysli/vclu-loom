package client

import (
	"fmt"

	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/session"
)

// Read sends a ReadRequest on s and calls done once with the whole report: every chunk
// acknowledged with a StatusResponse (8.4.3.4), lists joined. cancel ends it silently.
func (e *Engine) Read(s *session.Secure, req im.ReadRequest, done func(Report, error)) (cancel func(), err error) {
	payload, err := req.Encode()
	if err != nil {
		return nil, err
	}
	var asm assembler
	var t *txn
	t, err = e.start(s, func(op uint8, p []byte) {
		switch op {
		case im.OpReportData:
			rd, err := im.DecodeReportData(p)
			if err != nil {
				t.fail(fmt.Errorf("%w: %w", ErrMalformed, err), false)
				return
			}
			if rd.SubscriptionID.Present() {
				// A read's reports carry no subscription (TestReadUnexpectedSubscriptionId).
				t.fail(fmt.Errorf("%w: subscription ID in a read report", ErrMalformed), rd.SuppressResponse)
				return
			}
			if err := asm.add(&rd); err != nil {
				t.fail(err, rd.SuppressResponse)
				return
			}
			if rd.MoreChunked {
				t.status(im.Success)
				return
			}
			if !rd.SuppressResponse {
				t.status(im.Success)
			}
			rep, err := asm.finish()
			t.finish(err)
			if err == nil {
				done(rep, nil)
			}
		case im.OpStatusResponse:
			t.fail(statusError(p), false) // answered INVALID_ACTION, as ReadClient::OnMessageReceived
		default:
			t.fail(fmt.Errorf("%w: opcode %#x in a read", ErrMalformed, op), false)
		}
	}, func(err error) {
		if err != nil {
			done(Report{}, err)
		}
	})
	if err != nil {
		return nil, err
	}
	if err := t.send(im.OpReadRequest, payload); err != nil {
		t.cancel()
		return nil, err
	}
	return t.cancel, nil
}
