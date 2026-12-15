package im_test

import (
	"github.com/Domktorymysli/vclu-loom/access"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

// mockCluster keeps attribute values as anonymous-tag TLV and records writes.
type mockCluster struct {
	info    im.ClusterInfo
	version uint32
	values  map[uint32][]byte
	invoke  func(ctx *im.Context, cmd uint32, r *tlv.Reader) (im.Response, error)
	writes  []string
	// writeHook runs after each successful write.
	writeHook func()
}

func (c *mockCluster) Info() *im.ClusterInfo { return &c.info }
func (c *mockCluster) DataVersion() uint32   { return c.version }

func (c *mockCluster) Read(_ *im.Context, attr uint32, w *tlv.Writer, t tlv.Tag) error {
	b, ok := c.values[attr]
	if !ok {
		w.Uint(t, uint64(attr)) // default value: the attribute ID
		return w.Err()
	}
	r := tlv.NewReader(b)
	_ = r.Next()
	return w.Copy(t, r)
}

func (c *mockCluster) Write(_ *im.Context, attr uint32, op im.ListOp, r *tlv.Reader) error {
	if v, err := r.Uint(); err == nil && v == 0xBAD {
		return im.ConstraintError
	}
	w := tlv.NewWriter()
	if err := w.Copy(tlv.Anonymous(), r); err != nil {
		return im.InvalidDataType
	}
	b, _ := w.Bytes()
	if op == im.Append {
		c.writes = append(c.writes, "append")
	} else {
		c.values[attr] = b
		c.writes = append(c.writes, "replace")
	}
	c.version++
	if c.writeHook != nil {
		c.writeHook()
	}
	return nil
}

func (c *mockCluster) Invoke(ctx *im.Context, cmd uint32, r *tlv.Reader) (im.Response, error) {
	if c.invoke != nil {
		return c.invoke(ctx, cmd, r)
	}
	return im.Response{}, nil
}

type mockModel struct {
	endpoints []uint16
	clusters  map[uint16][]im.Cluster
}

func (m *mockModel) Endpoints() []uint16                   { return m.endpoints }
func (m *mockModel) Clusters(endpoint uint16) []im.Cluster { return m.clusters[endpoint] }

func (m *mockModel) add(endpoint uint16, c *mockCluster) *mockCluster {
	if m.clusters == nil {
		m.clusters = map[uint16][]im.Cluster{}
	}
	if len(m.clusters[endpoint]) == 0 {
		m.endpoints = append(m.endpoints, endpoint)
	}
	if c.values == nil {
		c.values = map[uint32][]byte{}
	}
	m.clusters[endpoint] = append(m.clusters[endpoint], c)
	return c
}

// Constants of connectedhomeip src/app/util/mock/Constants.h.
const (
	kMockEndpoint1 = 0xFFFE
	kMockEndpoint2 = 0xFFFD
	kMockEndpoint3 = 0xFFFC
)

func mockClusterID(id uint16) uint32   { return 0xFFF1_0000 | uint32(0xFC00+id) }
func mockAttributeID(id uint16) uint32 { return 0xFFF1_0000 | uint32(id) }

func attrs(ids ...uint16) []im.AttributeInfo {
	var out []im.AttributeInfo
	for _, id := range ids {
		out = append(out, im.AttributeInfo{ID: mockAttributeID(id), Read: access.View, Write: access.Operate})
	}
	return out
}

// chipMockModel is DefaultMockNodeConfig of connectedhomeip
// src/app/util/mock/attribute-storage.cpp:70-108 (ClusterRevision and FeatureMap
// are implicit here).
func chipMockModel() *mockModel {
	m := &mockModel{}
	m.add(kMockEndpoint1, &mockCluster{info: im.ClusterInfo{ID: mockClusterID(1)}})
	m.add(kMockEndpoint1, &mockCluster{info: im.ClusterInfo{ID: mockClusterID(2), Attributes: attrs(1)}})
	m.add(kMockEndpoint2, &mockCluster{info: im.ClusterInfo{ID: mockClusterID(1)}})
	m.add(kMockEndpoint2, &mockCluster{info: im.ClusterInfo{ID: mockClusterID(2), Attributes: attrs(1, 2)}})
	m.add(kMockEndpoint2, &mockCluster{info: im.ClusterInfo{ID: mockClusterID(3), Attributes: attrs(1, 2, 3)}})
	m.add(kMockEndpoint3, &mockCluster{info: im.ClusterInfo{ID: mockClusterID(1), Attributes: attrs(1)}})
	m.add(kMockEndpoint3, &mockCluster{info: im.ClusterInfo{ID: mockClusterID(2), Attributes: attrs(1, 2, 3, 4)}})
	m.add(kMockEndpoint3, &mockCluster{info: im.ClusterInfo{ID: mockClusterID(3)}})
	m.add(kMockEndpoint3, &mockCluster{info: im.ClusterInfo{ID: mockClusterID(4)}})
	return m
}
