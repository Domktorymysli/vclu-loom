package controller

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/Domktorymysli/vclu-loom/storage"
)

const nodePrefix = "ctrl-node-"

// NodeInfo is a commissioned node as the controller keeps it.
type NodeInfo struct {
	NodeID       uint64    `json:"node_id"`
	VendorID     uint16    `json:"vendor_id"`
	ProductID    uint16    `json:"product_id"`
	VendorName   string    `json:"vendor_name,omitempty"`
	ProductName  string    `json:"product_name,omitempty"`
	SerialNumber string    `json:"serial_number,omitempty"`
	UniqueID     string    `json:"unique_id,omitempty"`
	Label        string    `json:"label,omitempty"`
	Commissioned time.Time `json:"commissioned"`
	// Address is where the node last answered.
	Address netip.AddrPort `json:"address"`
	// FabricIndex is our fabric's index on the node (CurrentFabricIndex).
	FabricIndex uint8 `json:"fabric_index"`
}

// registry keeps the commissioned nodes in the store, one record per node. Loop only.
type registry struct {
	s     storage.Store
	nodes map[uint64]*NodeInfo
}

func nodeKey(id uint64) string { return fmt.Sprintf("%s%016X", nodePrefix, id) }

func loadRegistry(s storage.Store) (*registry, error) {
	r := &registry{s: s, nodes: map[uint64]*NodeInfo{}}
	keys, err := s.Keys()
	if err != nil {
		return nil, err
	}
	for _, k := range keys {
		if !strings.HasPrefix(k, nodePrefix) {
			continue
		}
		b, err := s.Get(k)
		if err != nil {
			return nil, err
		}
		var n NodeInfo
		if err := json.Unmarshal(b, &n); err != nil || nodeKey(n.NodeID) != k {
			return nil, fmt.Errorf("controller: node record %s corrupt", k)
		}
		r.nodes[n.NodeID] = &n
	}
	return r, nil
}

func (r *registry) put(n NodeInfo) error {
	b, err := json.Marshal(n)
	if err != nil {
		return err
	}
	if err := r.s.Set(nodeKey(n.NodeID), b); err != nil {
		return err
	}
	r.nodes[n.NodeID] = &n
	return nil
}

func (r *registry) get(id uint64) (NodeInfo, bool) {
	n, ok := r.nodes[id]
	if !ok {
		return NodeInfo{}, false
	}
	return *n, true
}

func (r *registry) remove(id uint64) error {
	delete(r.nodes, id)
	return r.s.Delete(nodeKey(id))
}

func (r *registry) all() []NodeInfo {
	out := make([]NodeInfo, 0, len(r.nodes))
	for _, n := range r.nodes {
		out = append(out, *n)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].NodeID < out[j].NodeID })
	return out
}
