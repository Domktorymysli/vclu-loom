package clock

import (
	"slices"
	"testing"
	"time"
)

var epoch = time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC)

func TestFakeOrder(t *testing.T) {
	c := NewFake(epoch)
	var got []string
	var at []time.Duration
	rec := func(s string) func() {
		return func() { got = append(got, s); at = append(at, c.Now().Sub(epoch)) }
	}
	c.AfterFunc(30*time.Millisecond, rec("c"))
	c.AfterFunc(10*time.Millisecond, rec("a"))
	c.AfterFunc(10*time.Millisecond, rec("b")) // same deadline: scheduling order
	stop := c.AfterFunc(20*time.Millisecond, rec("never"))
	if !stop.Stop() || stop.Stop() {
		t.Fatal("Stop should report pending once")
	}
	c.AfterFunc(15*time.Millisecond, func() {
		got = append(got, "nested")
		c.AfterFunc(5*time.Millisecond, rec("child")) // due at 20 ms, inside the window
	})
	c.Advance(25 * time.Millisecond)
	if want := []string{"a", "b", "nested", "child"}; !slices.Equal(got, want) {
		t.Fatalf("order %v, want %v", got, want)
	}
	if want := []time.Duration{10 * time.Millisecond, 10 * time.Millisecond, 20 * time.Millisecond}; !slices.Equal(at, want) {
		t.Fatalf("times %v, want %v", at, want)
	}
	if c.Now().Sub(epoch) != 25*time.Millisecond {
		t.Fatalf("now %v", c.Now().Sub(epoch))
	}
	if p := c.Pending(); len(p) != 1 || p[0].Sub(epoch) != 30*time.Millisecond {
		t.Fatalf("pending %v", p)
	}
	c.Advance(5 * time.Millisecond)
	if got[len(got)-1] != "c" {
		t.Fatalf("c did not run at its deadline: %v", got)
	}
}

func TestFakeNeverBackwards(t *testing.T) {
	c := NewFake(epoch)
	c.Set(epoch.Add(-time.Second))
	if !c.Now().Equal(epoch) {
		t.Fatal("clock moved backwards")
	}
	ran := false
	c.AfterFunc(-time.Second, func() { ran = true })
	c.Advance(0)
	if !ran {
		t.Fatal("negative delay did not run at the next Advance")
	}
}

func TestReal(t *testing.T) {
	c := Real()
	if c.Now().IsZero() {
		t.Fatal("zero time")
	}
	tm := c.AfterFunc(time.Hour, func() {})
	if !tm.Stop() {
		t.Fatal("Stop on a pending real timer")
	}
}
