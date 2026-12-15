package im

import "github.com/Domktorymysli/vclu-loom/dm"

// MaxDirtyPaths bounds a subscription's dirty set (CHIP_IM_SERVER_MAX_NUM_DIRTY_SET);
// past it paths are merged into wildcards as CHIP's Engine::InsertPathIntoDirtySet does.
const MaxDirtyPaths = 8

// dirtySet is the attribute paths changed since a subscription's last report.
type dirtySet []AttributePath

// superset reports whether a covers every path b covers (CHIP IsAttributePathSupersetOf).
func superset(a, b AttributePath) bool {
	covers := func(x, y dm.Optional[uint32]) bool {
		xv, ok := x.Get()
		yv, yok := y.Get()
		return !ok || yok && xv == yv
	}
	if e, ok := a.Endpoint.Get(); ok {
		if be, bok := b.Endpoint.Get(); !bok || be != e {
			return false
		}
	}
	if li, ok := a.ListIndex.Get(); ok {
		if bli, bok := b.ListIndex.Get(); !bok || bli != li {
			return false
		}
	}
	return covers(a.Cluster, b.Cluster) && covers(a.Attribute, b.Attribute)
}

// intersects reports whether a and b share a concrete attribute path.
func intersects(a, b AttributePath) bool {
	eq16 := func(x, y dm.Optional[uint16]) bool {
		xv, xok := x.Get()
		yv, yok := y.Get()
		return !xok || !yok || xv == yv
	}
	eq32 := func(x, y dm.Optional[uint32]) bool {
		xv, xok := x.Get()
		yv, yok := y.Get()
		return !xok || !yok || xv == yv
	}
	return eq16(a.Endpoint, b.Endpoint) && eq32(a.Cluster, b.Cluster) && eq32(a.Attribute, b.Attribute)
}

// mergeOverlapped folds p into the first path that covers it or that it covers (CHIP MergeOverlappedAttributePath).
func (d dirtySet) mergeOverlapped(p AttributePath) bool {
	for i, q := range d {
		if superset(q, p) {
			return true
		}
		if superset(p, q) {
			d[i] = p
			return true
		}
	}
	return false
}

// mergeBy collapses paths with the same key into one wider path (CHIP
// MergeDirtyPathsUnderSameCluster and ...UnderSameEndpoint); it reports whether any went.
func (d *dirtySet) mergeBy(key func(AttributePath) (any, bool), widen func(AttributePath) AttributePath) bool {
	out := (*d)[:0]
	seen := map[any]int{}
	merged := false
	for _, p := range *d {
		k, ok := key(p)
		if !ok {
			out = append(out, p)
			continue
		}
		if i, dup := seen[k]; dup {
			out[i] = widen(out[i])
			merged = true
			continue
		}
		seen[k] = len(out)
		out = append(out, p)
	}
	*d = out
	return merged
}

// insert adds a changed path (CHIP Engine::InsertPathIntoDirtySet).
func (d *dirtySet) insert(p AttributePath) {
	p.ListIndex = dm.Optional[dm.Nullable[uint16]]{}
	p.Node = dm.Optional[uint64]{}
	p.EnableTagCompression = dm.Optional[bool]{}
	p.WildcardPathFlags, p.WildcardFilterConfig = dm.Optional[uint32]{}, dm.Optional[uint32]{}
	if d.mergeOverlapped(p) {
		return
	}
	if len(*d) >= MaxDirtyPaths && !d.mergeBy(sameCluster, wildAttribute) && !d.mergeBy(sameEndpoint, wildCluster) {
		*d = dirtySet{{}}
	}
	if d.mergeOverlapped(p) {
		return
	}
	*d = append(*d, p)
}

type clusterKey struct {
	ep   uint16
	cl   uint32
	hasE bool
}

func sameCluster(p AttributePath) (any, bool) {
	c, ok := p.Cluster.Get()
	if !ok {
		return nil, false
	}
	e, hasE := p.Endpoint.Get()
	return clusterKey{e, c, hasE}, true
}

func sameEndpoint(p AttributePath) (any, bool) {
	e, ok := p.Endpoint.Get()
	return e, ok
}

func wildAttribute(p AttributePath) AttributePath {
	p.Attribute = dm.Optional[uint32]{}
	return p
}

func wildCluster(p AttributePath) AttributePath {
	p.Cluster = dm.Optional[uint32]{}
	p.Attribute = dm.Optional[uint32]{}
	return p
}

// covers reports whether the set includes a concrete path.
func (d dirtySet) covers(cp ConcretePath) bool {
	for _, p := range d {
		if superset(p, cp.ib()) {
			return true
		}
	}
	return false
}
