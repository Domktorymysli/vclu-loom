package session

import "testing"

// Active and Count list only active sessions, by kind, without probing every ID.
func TestActiveAndCount(t *testing.T) {
	w := newWorld(t)
	m := w.bob.sm
	if m.Count(0) != 0 || len(m.Active(0)) != 0 {
		t.Fatal("empty table counted sessions")
	}
	inject(t, m, CASE, 9, 1, false, w.alice.addr, 1, 2)
	inject(t, m, PASE, 3, 2, false, w.alice.addr, 0, 0)
	c := inject(t, m, CASE, 5, 3, false, w.alice.addr, 1, 3)
	if _, err := m.Allocate(CASE); err != nil { // establishing: not counted
		t.Fatal(err)
	}
	if got := m.Count(CASE); got != 2 {
		t.Fatalf("Count(CASE) = %d, want 2", got)
	}
	if got := m.Count(PASE); got != 1 {
		t.Fatalf("Count(PASE) = %d, want 1", got)
	}
	if got := m.Count(0); got != 3 {
		t.Fatalf("Count(0) = %d, want 3", got)
	}
	ids := func(ss []*Secure) (out []uint16) {
		for _, s := range ss {
			out = append(out, s.LocalSessionID())
		}
		return out
	}
	if got := ids(m.Active(CASE)); len(got) != 2 || got[0] != 5 || got[1] != 9 {
		t.Fatalf("Active(CASE) = %v, want [5 9]", got)
	}
	c.Close()
	if got := m.Count(CASE); got != 1 {
		t.Fatalf("Count(CASE) after Close = %d, want 1", got)
	}
}
