package client

import (
	"fmt"
	"time"

	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/session"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

// AttributeWrite is one attribute to write.
type AttributeWrite struct {
	Endpoint           uint16
	Cluster, Attribute uint32
	// Data is the value as one anonymous TLV element (see Encode).
	Data []byte
	// DataVersion, when set, makes the write conditional (8.7.3.2 DATA_VERSION_MISMATCH).
	DataVersion dm.Optional[uint32]
}

// Encode encodes a value for AttributeWrite.Data.
func Encode(v im.Encoder) ([]byte, error) { return encodeElement(v) }

// chunkLimit is the largest WriteRequest payload; a var for tests.
var chunkLimit = im.MaxPayload

// writeChunks packs the writes into WriteRequests of at most limit bytes. A list that does
// not fit is sent as ReplaceAll with an empty list and one AppendItem per entry
// (10.6.4.3.1; connectedhomeip WriteClient::PutPreencodedAttribute).
func writeChunks(ws []AttributeWrite, timed bool, limit int) ([][]byte, error) {
	var ibs []im.AttributeData
	for _, w := range ws {
		path := im.AttributePath{Endpoint: dm.Some(w.Endpoint), Cluster: dm.Some(w.Cluster), Attribute: dm.Some(w.Attribute)}
		whole := im.AttributeData{DataVersion: w.DataVersion, Path: path, Data: w.Data}
		if fits([]im.AttributeData{whole}, timed, limit) {
			ibs = append(ibs, whole)
			continue
		}
		r := tlv.NewReader(w.Data)
		if err := r.Next(); err != nil {
			return nil, err
		}
		if r.Kind() != tlv.KindArray {
			return nil, fmt.Errorf("%w: attribute %#x does not fit a message", ErrTooLarge, w.Attribute)
		}
		empty, _ := tlv.Encode([]tlv.Value{{Kind: tlv.KindArray}})
		ibs = append(ibs, im.AttributeData{DataVersion: w.DataVersion, Path: path, Data: empty})
		if err := r.Enter(); err != nil {
			return nil, err
		}
		for {
			more, err := dm.NextElem(r)
			if err != nil {
				return nil, err
			}
			if !more {
				break
			}
			iw := tlv.NewWriter()
			if err := iw.Copy(tlv.Anonymous(), r); err != nil {
				return nil, err
			}
			item, err := iw.Bytes()
			if err != nil {
				return nil, err
			}
			ap := path
			ap.ListIndex = dm.Some(dm.Null[uint16]())
			ibs = append(ibs, im.AttributeData{Path: ap, Data: item})
		}
	}
	var out [][]byte
	var cur []im.AttributeData
	for _, ib := range ibs {
		if fits(append(cur, ib), timed, limit) {
			cur = append(cur, ib)
			continue
		}
		if len(cur) == 0 {
			return nil, fmt.Errorf("%w: a list entry does not fit a message", ErrTooLarge)
		}
		b, err := im.WriteRequest{TimedRequest: timed, WriteRequests: cur, MoreChunked: true}.Encode()
		if err != nil {
			return nil, err
		}
		out = append(out, b)
		cur = []im.AttributeData{ib}
		if !fits(cur, timed, limit) {
			return nil, fmt.Errorf("%w: a list entry does not fit a message", ErrTooLarge)
		}
	}
	b, err := im.WriteRequest{TimedRequest: timed, WriteRequests: cur}.Encode()
	if err != nil {
		return nil, err
	}
	return append(out, b), nil
}

func fits(ibs []im.AttributeData, timed bool, limit int) bool {
	// Measured with MoreChunked set, as every chunk but the last carries it.
	b, err := im.WriteRequest{TimedRequest: timed, WriteRequests: ibs, MoreChunked: true}.Encode()
	return err == nil && len(b) <= limit
}

// Write writes attributes on s (8.7), in chunks when they do not fit one message, each
// chunk answered by a WriteResponse before the next. done gets every AttributeStatusIB.
func (e *Engine) Write(s *session.Secure, ws []AttributeWrite, timed time.Duration, done func([]im.AttributeStatus, error)) (cancel func(), err error) {
	chunks, err := writeChunks(ws, timed > 0, chunkLimit)
	if err != nil {
		return nil, err
	}
	if timed > 0 && len(chunks) > 1 {
		return nil, fmt.Errorf("%w: a timed write is not chunked (10.7.6.2)", ErrTooLarge)
	}
	var t *txn
	var statuses []im.AttributeStatus
	next := 0
	sendNext := func() {
		c := chunks[next]
		next++
		if err := t.send(im.OpWriteRequest, c); err != nil {
			t.finish(err)
		}
	}
	handle := func(op uint8, p []byte) {
		switch op {
		case im.OpWriteResponse:
			wr, err := im.DecodeWriteResponse(p)
			if err != nil {
				t.fail(fmt.Errorf("%w: %w", ErrMalformed, err), false)
				return
			}
			if len(statuses)+len(wr.WriteResponses) > 4*len(ws)+len(chunks)*64 {
				t.fail(fmt.Errorf("%w: too many write statuses", ErrMalformed), false)
				return
			}
			statuses = append(statuses, wr.WriteResponses...)
			if next < len(chunks) {
				sendNext()
				return
			}
			t.finish(nil)
			done(statuses, nil)
		case im.OpStatusResponse:
			t.finish(statusError(p))
		default:
			t.fail(fmt.Errorf("%w: opcode %#x in a write", ErrMalformed, op), false)
		}
	}
	t, err = e.start(s, handle, func(err error) {
		if err != nil {
			done(nil, err)
		}
	})
	if err != nil {
		return nil, err
	}
	if timed > 0 {
		err = t.timedThen(timed, sendNext, handle)
	} else {
		c := chunks[0]
		next = 1
		err = t.send(im.OpWriteRequest, c)
	}
	if err != nil {
		t.cancel()
		return nil, err
	}
	return t.cancel, nil
}

// WriteError returns the first failed status of a write, nil when all succeeded.
func WriteError(statuses []im.AttributeStatus) error {
	for _, st := range statuses {
		if st.Status.Status != im.Success {
			if p, ok := concrete(st.Path); ok {
				return fmt.Errorf("client: write %d/%#x/%#x: %w", p.Endpoint, p.Cluster, p.Attribute, st.Status.Err())
			}
			return st.Status.Err()
		}
	}
	return nil
}
