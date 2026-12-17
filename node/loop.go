package node

import (
	"bytes"
	"runtime"
	"strconv"

	"github.com/Domktorymysli/vclu-loom/session"
)

// enter marks the calling goroutine as the loop until the returned func runs.
func (n *Node) enter() func() {
	prev := n.running.Swap(goid())
	return func() {
		n.running.Store(prev)
		n.caseN.Store(int32(n.sm.Count(session.CASE)))
	}
}

// onLoop reports whether the caller is the goroutine running the node's code now.
func (n *Node) onLoop() bool {
	g := n.running.Load()
	return g != 0 && g == goid()
}

// goid is the calling goroutine's ID; the runtime offers no other way to tell the loop apart.
func goid() uint64 {
	var buf [64]byte
	b := bytes.TrimPrefix(buf[:runtime.Stack(buf[:], false)], []byte("goroutine "))
	if i := bytes.IndexByte(b, ' '); i > 0 {
		b = b[:i]
	}
	id, _ := strconv.ParseUint(string(b), 10, 64)
	return id
}
