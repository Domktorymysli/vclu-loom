package im

import (
	"testing"

	"github.com/Domktorymysli/vclu-loom/dm"
)

// Ports of connectedhomeip src/app/tests/TestReportingEngine.cpp at 3e201930, on a
// subscription's dirty set (CHIP keeps one global set; the merge rules are the same).

func dp(e, c, a int) AttributePath {
	var p AttributePath
	if e >= 0 {
		p.Endpoint = dm.Some(uint16(e))
	}
	if c >= 0 {
		p.Cluster = dm.Some(uint32(c))
	}
	if a >= 0 {
		p.Attribute = dm.Some(uint32(a))
	}
	return p
}

const wild = -1

// TestMergeOverlappedAttributePath (:369)
func TestCHIPMergeOverlappedAttributePath(t *testing.T) {
	d := dirtySet{dp(1, 1, 1)}
	if d.mergeOverlapped(dp(1, 1, 3)) {
		t.Error("(1,1,3) merged into (1,1,1)")
	}
	li := dp(1, 1, 1)
	li.ListIndex = dm.Some(dm.NonNull[uint16](2))
	if !d.mergeOverlapped(li) {
		t.Error("(1,1,1)[2] not merged")
	}
	if !d.mergeOverlapped(dp(1, 1, wild)) {
		t.Error("(1,1,*) not merged")
	}
	if !d.mergeOverlapped(dp(wild, wild, wild)) || d[0].Cluster.Present() || d[0].Attribute.Present() {
		t.Errorf("(*,*,*): %+v", d[0])
	}
	if !d.mergeOverlapped(dp(wild, wild, wild)) || d[0].Endpoint.Present() {
		t.Errorf("all wildcard: %+v", d[0])
	}
}

// TestMergeAttributePathWhenDirtySetPoolExhausted (:424)
func TestCHIPMergeAttributePathWhenDirtySetPoolExhausted(t *testing.T) {
	const ep, cl = 1, 6 // kTestEndpointId, kTestClusterId
	for _, c := range []struct {
		line  int
		fill  func(i int) AttributePath
		added AttributePath
		want  []AttributePath
	}{
		{432, func(i int) AttributePath { return dp(ep, cl, i) }, dp(ep, cl, MaxDirtyPaths+1), []AttributePath{dp(ep, cl, wild)}},
		{446, func(i int) AttributePath { return dp(ep, i, 1) }, dp(ep, MaxDirtyPaths+1, 1), []AttributePath{dp(ep, wild, wild)}},
		{460, func(i int) AttributePath { return dp(i, i, i) }, dp(MaxDirtyPaths+1, 1, 1), []AttributePath{{}}},
		{474, func(i int) AttributePath { return dp(ep, cl, i) }, dp(ep+1, cl+1, 1), []AttributePath{dp(ep, cl, wild), dp(ep+1, cl+1, 1)}},
		{489, func(i int) AttributePath { return dp(ep, i, 1) }, dp(ep+1, cl+1, 1), []AttributePath{dp(ep, wild, wild), dp(ep+1, cl+1, 1)}},
	} {
		var d dirtySet
		for i := 1; i <= MaxDirtyPaths; i++ {
			d = append(d, c.fill(i))
		}
		d.insert(c.added)
		if len(d) != len(c.want) {
			t.Errorf(":%d: %d paths %+v", c.line, len(d), d)
			continue
		}
		for i := range d {
			if d[i] != c.want[i] {
				t.Errorf(":%d: path %d %+v, want %+v", c.line, i, d[i], c.want[i])
			}
		}
	}
}

// The dirty set never grows past MaxDirtyPaths, whatever is inserted.
func TestDirtySetBounded(t *testing.T) {
	var d dirtySet
	for i := range 1000 {
		d.insert(dp(i%37, i%11, i))
		if len(d) > MaxDirtyPaths {
			t.Fatalf("%d paths", len(d))
		}
	}
	if !d.covers(ConcretePath{5, 5, 999}) {
		t.Fatal("a changed path is not covered")
	}
}
