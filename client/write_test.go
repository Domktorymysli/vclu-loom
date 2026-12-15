package client

import (
	"errors"
	"testing"
	"time"

	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/internal/stacktest"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

func octList(n, size int) []byte {
	l := tlv.Value{Kind: tlv.KindArray}
	for i := 0; i < n; i++ {
		b := make([]byte, size)
		if size > 0 {
			b[0] = byte(i)
		}
		l.Children = append(l.Children, tlv.Value{Kind: tlv.KindBytes, Bytes: b})
	}
	out, _ := tlv.Encode([]tlv.Value{l})
	return out
}

func listLen(t *testing.T, b []byte) int {
	t.Helper()
	v, err := tlv.Decode(b)
	if err != nil || len(v) != 1 || v[0].Kind != tlv.KindArray {
		t.Fatalf("%v %v", v, err)
	}
	return len(v[0].Children)
}

// Ports of connectedhomeip src/controller/tests/TestWriteChunking.cpp at 3e201930.

// TestListChunking (:354): a 5-entry list written with the message limit swept over 100
// sizes; whenever it is chunked the server gets ReplaceAll(empty) and one AppendItem per
// entry and answers each with SUCCESS (kTestListLength + 1 statuses), and no exchange is left.
func TestCHIPWriteListChunking(t *testing.T) {
	const n = 5
	x := newWorld(t)
	defer func(l int) { chunkLimit = l }(chunkLimit)
	chunked := 0
	base := 0
	for l := 20; base == 0; l++ {
		if _, err := writeChunks([]AttributeWrite{{Endpoint: 1, Cluster: testCluster, Attribute: attrListOct, Data: octList(n, 8)}}, false, l); err == nil {
			base = l // the smallest limit an AppendItem fits
		}
	}
	for i := 100; i > 0; i-- {
		chunkLimit = base + i
		x.c.writes = nil
		st, err := x.write(0, AttributeWrite{Endpoint: 1, Cluster: testCluster, Attribute: attrListOct, Data: octList(n, 8)})
		if err != nil || WriteError(st) != nil {
			t.Fatalf("limit %d: %v %v", chunkLimit, err, WriteError(st))
		}
		if len(x.c.writes) > 1 {
			chunked++
			if len(st) != n+1 || x.c.writes[0] != "replace" || x.c.writes[1] != "append" {
				t.Fatalf("limit %d: %d statuses, writes %v", chunkLimit, len(st), x.c.writes)
			}
		}
		if got := listLen(t, x.c.values[attrListOct]); got != n {
			t.Fatalf("limit %d: device has %d entries", chunkLimit, got)
		}
		x.noExchanges()
	}
	if chunked == 0 || chunked == 100 {
		t.Fatalf("%d of 100 sizes chunked", chunked)
	}
}

// TestBadChunking (:542): entries from 850 bytes up to the message size; those that cannot
// fit are refused before anything is sent, the others are written whole.
func TestCHIPWriteBadChunking(t *testing.T) {
	x := newWorld(t)
	sent, refused := false, false
	for size := 850; size < im.MaxPayload; size += 7 {
		ws := []AttributeWrite{{Endpoint: 1, Cluster: testCluster, Attribute: attrListOct, Data: octList(5, size)}}
		_, err := x.e.Write(x.sess, ws, 0, func([]im.AttributeStatus, error) {})
		if errors.Is(err, ErrTooLarge) {
			refused = true
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		x.w.Run(time.Minute)
		if got := listLen(t, x.c.values[attrListOct]); got != 5 {
			t.Fatalf("size %d: %d entries", size, got)
		}
		sent = true
	}
	if !sent || !refused {
		t.Fatalf("sent %v refused %v", sent, refused)
	}
	x.noExchanges()
}

// TestWriteRoundtrip (:1727), VersionMatch (:1633) and VersionMismatch (:1678) of
// TestWriteInteraction.cpp: a value, a conditional write with the right and a wrong version.
func TestCHIPWriteRoundtrip(t *testing.T) {
	x := newWorld(t)
	b, _ := Encode(UintValue(77))
	if st, err := x.write(0, AttributeWrite{Endpoint: 1, Cluster: testCluster, Attribute: attrInt32u, Data: b}); err != nil || WriteError(st) != nil {
		t.Fatal(err, st)
	}
	v := x.c.version
	if st, err := x.write(0, AttributeWrite{Endpoint: 1, Cluster: testCluster, Attribute: attrInt32u, Data: b, DataVersion: dm.Some(v)}); err != nil || WriteError(st) != nil {
		t.Fatal(err, st)
	}
	st, err := x.write(0, AttributeWrite{Endpoint: 1, Cluster: testCluster, Attribute: attrInt32u, Data: b, DataVersion: dm.Some(v + 100)})
	if err != nil || !errors.Is(WriteError(st), im.DataVersionMismatch) {
		t.Fatal(err, st)
	}
	// Timed attribute: refused without, written with a Timed Request.
	st, _ = x.write(0, AttributeWrite{Endpoint: 1, Cluster: testCluster, Attribute: attrTimed, Data: b})
	if !errors.Is(WriteError(st), im.NeedsTimedInteraction) {
		t.Fatal(st)
	}
	if st, err := x.write(time.Second, AttributeWrite{Endpoint: 1, Cluster: testCluster, Attribute: attrTimed, Data: b}); err != nil || WriteError(st) != nil {
		t.Fatal(err, st)
	}
	x.noExchanges()
}

// A Timed Write is never chunked (10.7.6.2; CHIP WriteClient refuses it): a list that needs
// chunks is refused before anything is sent.
func TestTimedChunkedWrite(t *testing.T) {
	x := newWorld(t)
	defer func(l int) { chunkLimit = l }(chunkLimit)
	chunkLimit = 90
	_, err := x.e.Write(x.sess, []AttributeWrite{{Endpoint: 1, Cluster: testCluster, Attribute: attrListInt, Data: octList(6, 10)}},
		2*time.Second, func([]im.AttributeStatus, error) {})
	if !errors.Is(err, ErrTooLarge) {
		t.Fatal(err)
	}
	if x.ctrl.Ex.Count() != 0 {
		t.Fatal("exchange opened")
	}
}

// A device that answers a chunk with a StatusResponse ends the write with that status
// (TestWriteInteraction ListWriteFailureAfterUnexpectedStatusResponse :1445).
func TestWriteStatusResponse(t *testing.T) {
	x := newWorld(t)
	b, _ := im.StatusResponse{Status: im.Busy}.Encode()
	x.script(func(op uint8, _ []byte) []stacktest.Msg {
		return []stacktest.Msg{{Opcode: im.OpStatusResponse, Payload: b}}
	})
	if _, err := x.write(0, AttributeWrite{Endpoint: 1, Cluster: testCluster, Attribute: attrInt32u, Data: []byte{0x04, 1}}); !errors.Is(err, im.Busy) {
		t.Fatal(err)
	}
}
