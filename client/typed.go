package client

import (
	"context"
	"fmt"
	"time"

	"github.com/Domktorymysli/vclu-loom/clusters/basicinformation"
	"github.com/Domktorymysli/vclu-loom/clusters/levelcontrol"
	"github.com/Domktorymysli/vclu-loom/clusters/onoff"
	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

// Decoder decodes a value from the element r is positioned on.
type Decoder[T any] func(r *tlv.Reader) (T, error)

// Decoders of the base types (spec 7.18).
var (
	DecodeBool   Decoder[bool]   = func(r *tlv.Reader) (bool, error) { return r.Bool() }
	DecodeString Decoder[string] = dm.GetString
	DecodeBytes  Decoder[[]byte] = dm.GetBytes
	DecodeUint8  Decoder[uint8]  = func(r *tlv.Reader) (uint8, error) { return dm.GetUint[uint8](r, 8, false) }
	DecodeUint16 Decoder[uint16] = func(r *tlv.Reader) (uint16, error) { return dm.GetUint[uint16](r, 16, false) }
	DecodeUint32 Decoder[uint32] = func(r *tlv.Reader) (uint32, error) { return dm.GetUint[uint32](r, 32, false) }
	DecodeUint64 Decoder[uint64] = func(r *tlv.Reader) (uint64, error) { return dm.GetUint[uint64](r, 64, false) }
	DecodeInt16  Decoder[int16]  = func(r *tlv.Reader) (int16, error) { return dm.GetInt[int16](r, 16, false) }
)

// Nullable decodes null or a value.
func Nullable[T any](d Decoder[T]) Decoder[dm.Nullable[T]] {
	return func(r *tlv.Reader) (dm.Nullable[T], error) {
		if dm.IsNull(r) {
			return dm.Null[T](), nil
		}
		v, err := d(r)
		if err != nil {
			return dm.Null[T](), err
		}
		return dm.NonNull(v), nil
	}
}

// List decodes a list attribute.
func List[T any](d Decoder[T]) Decoder[[]T] {
	return func(r *tlv.Reader) ([]T, error) {
		if err := dm.EnterArray(r); err != nil {
			return nil, err
		}
		var out []T
		for {
			more, err := dm.NextElem(r)
			if err != nil || !more {
				return out, err
			}
			v, err := d(r)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
	}
}

// Struct decodes a generated structure type.
func Struct[T any, PT interface {
	*T
	DecodeTLV(*tlv.Reader) error
}]() Decoder[T] {
	return func(r *tlv.Reader) (T, error) {
		var v T
		err := PT(&v).DecodeTLV(r)
		return v, err
	}
}

// Decode decodes one attribute value.
func Decode[T any](v AttributeValue, d Decoder[T]) (T, error) {
	var zero T
	r, err := v.Reader()
	if err != nil {
		return zero, err
	}
	out, err := d(r)
	if err != nil {
		return zero, fmt.Errorf("%w: %d/%#x/%#x: %w", ErrMalformed, v.Path.Endpoint, v.Path.Cluster, v.Path.Attribute, err)
	}
	return out, nil
}

// Path is a concrete attribute path for reads.
func Path(endpoint uint16, cluster, attr uint32) im.AttributePath {
	return im.AttributePath{Endpoint: dm.Some(endpoint), Cluster: dm.Some(cluster), Attribute: dm.Some(attr)}
}

// ReadAttribute reads one attribute and decodes it.
func ReadAttribute[T any](ctx context.Context, n *Node, endpoint uint16, cluster, attr uint32, d Decoder[T]) (T, error) {
	var zero T
	rep, err := n.Read(ctx, im.ReadRequest{AttributeRequests: []im.AttributePath{Path(endpoint, cluster, attr)}, FabricFiltered: true})
	if err != nil {
		return zero, err
	}
	v, ok := rep.Attribute(endpoint, cluster, attr)
	if !ok {
		return zero, ErrNoValue
	}
	return Decode(v, d)
}

// InvokeResponse invokes a command with a response command and decodes it into R.
func InvokeResponse[R any, PR interface {
	*R
	DecodeTLV(*tlv.Reader) error
}](ctx context.Context, n *Node, c Command) (R, error) {
	var out R
	res, err := n.Invoke(ctx, c)
	if err != nil {
		return out, err
	}
	err = res.Decode(PR(&out))
	return out, err
}

// value encodes a scalar for writes.
type value struct {
	put func(w *tlv.Writer, t tlv.Tag)
}

func (v value) EncodeTLV(w *tlv.Writer, t tlv.Tag) error { v.put(w, t); return w.Err() }

// Value encoders of the base types, for WriteAttribute.
func BoolValue(b bool) im.Encoder { return value{func(w *tlv.Writer, t tlv.Tag) { w.Bool(t, b) }} }

// UintValue encodes an unsigned integer.
func UintValue(u uint64) im.Encoder { return value{func(w *tlv.Writer, t tlv.Tag) { w.Uint(t, u) }} }

// IntValue encodes a signed integer.
func IntValue(i int64) im.Encoder { return value{func(w *tlv.Writer, t tlv.Tag) { w.Int(t, i) }} }

// StringValue encodes a character string.
func StringValue(s string) im.Encoder {
	return value{func(w *tlv.Writer, t tlv.Tag) { w.String(t, s) }}
}

// WriteAttribute writes one attribute; timed > 0 makes it a Timed Write.
func WriteAttribute(ctx context.Context, n *Node, endpoint uint16, cluster, attr uint32, v im.Encoder, timed time.Duration) error {
	b, err := Encode(v)
	if err != nil {
		return err
	}
	_, err = n.Write(ctx, timed, AttributeWrite{Endpoint: endpoint, Cluster: cluster, Attribute: attr, Data: b})
	return err
}

// On/Off (Application Clusters 1.5).

// On sends On to an On/Off cluster.
func (n *Node) On(ctx context.Context, endpoint uint16) error {
	_, err := n.Invoke(ctx, Command{Endpoint: endpoint, Cluster: onoff.ID, Command: uint32(onoff.CommandOn)})
	return err
}

// Off sends Off.
func (n *Node) Off(ctx context.Context, endpoint uint16) error {
	_, err := n.Invoke(ctx, Command{Endpoint: endpoint, Cluster: onoff.ID, Command: uint32(onoff.CommandOff)})
	return err
}

// Toggle sends Toggle.
func (n *Node) Toggle(ctx context.Context, endpoint uint16) error {
	_, err := n.Invoke(ctx, Command{Endpoint: endpoint, Cluster: onoff.ID, Command: uint32(onoff.CommandToggle)})
	return err
}

// OnOff reads the OnOff attribute.
func (n *Node) OnOff(ctx context.Context, endpoint uint16) (bool, error) {
	return ReadAttribute(ctx, n, endpoint, onoff.ID, uint32(onoff.AttributeOnOff), DecodeBool)
}

// Level Control (Application Clusters 1.6).

// MoveToLevel sends MoveToLevel, or MoveToLevelWithOnOff with withOnOff; transition in
// tenths of a second, null for the device's default.
func (n *Node) MoveToLevel(ctx context.Context, endpoint uint16, level uint8, transition dm.Nullable[uint16], withOnOff bool) error {
	cmd := levelcontrol.CommandMoveToLevel
	if withOnOff {
		cmd = levelcontrol.CommandMoveToLevelWithOnOff
	}
	_, err := n.Invoke(ctx, Command{Endpoint: endpoint, Cluster: levelcontrol.ID, Command: uint32(cmd),
		Fields: &levelcontrol.MoveToLevelRequest{Level: level, TransitionTime: transition}})
	return err
}

// CurrentLevel reads CurrentLevel (null when unknown).
func (n *Node) CurrentLevel(ctx context.Context, endpoint uint16) (dm.Nullable[uint8], error) {
	return ReadAttribute(ctx, n, endpoint, levelcontrol.ID, uint32(levelcontrol.AttributeCurrentLevel), Nullable(DecodeUint8))
}

// BasicInfo is the Basic Information a controller keeps about a node (Core 11.1).
type BasicInfo struct {
	VendorName            string
	VendorID              uint16
	ProductName           string
	ProductID             uint16
	NodeLabel             string
	SerialNumber          string
	SoftwareVersion       uint32
	SoftwareVersionString string
	UniqueID              string
}

// BasicInformation reads the Basic Information cluster of endpoint 0; optional attributes
// the node lacks stay empty.
func (n *Node) BasicInformation(ctx context.Context) (BasicInfo, error) {
	attrs := []basicinformation.AttributeID{basicinformation.AttributeVendorName, basicinformation.AttributeVendorID,
		basicinformation.AttributeProductName, basicinformation.AttributeProductID, basicinformation.AttributeNodeLabel,
		basicinformation.AttributeSerialNumber, basicinformation.AttributeSoftwareVersion,
		basicinformation.AttributeSoftwareVersionString, basicinformation.AttributeUniqueID}
	req := im.ReadRequest{FabricFiltered: true}
	for _, a := range attrs {
		req.AttributeRequests = append(req.AttributeRequests, Path(0, basicinformation.ID, uint32(a)))
	}
	rep, err := n.Read(ctx, req)
	if err != nil {
		return BasicInfo{}, err
	}
	return ParseBasicInfo(rep)
}

// ParseBasicInfo takes Basic Information from a report; VendorID and ProductID are required.
func ParseBasicInfo(rep Report) (BasicInfo, error) {
	var bi BasicInfo
	str := func(a basicinformation.AttributeID, dst *string) {
		if v, ok := rep.Attribute(0, basicinformation.ID, uint32(a)); ok {
			if s, err := Decode(v, DecodeString); err == nil {
				*dst = s
			}
		}
	}
	str(basicinformation.AttributeVendorName, &bi.VendorName)
	str(basicinformation.AttributeProductName, &bi.ProductName)
	str(basicinformation.AttributeNodeLabel, &bi.NodeLabel)
	str(basicinformation.AttributeSerialNumber, &bi.SerialNumber)
	str(basicinformation.AttributeSoftwareVersionString, &bi.SoftwareVersionString)
	str(basicinformation.AttributeUniqueID, &bi.UniqueID)
	if v, ok := rep.Attribute(0, basicinformation.ID, uint32(basicinformation.AttributeSoftwareVersion)); ok {
		bi.SoftwareVersion, _ = Decode(v, DecodeUint32)
	}
	for _, x := range []struct {
		a   basicinformation.AttributeID
		dst *uint16
	}{{basicinformation.AttributeVendorID, &bi.VendorID}, {basicinformation.AttributeProductID, &bi.ProductID}} {
		v, ok := rep.Attribute(0, basicinformation.ID, uint32(x.a))
		if !ok {
			return bi, fmt.Errorf("%w: Basic Information %#x missing", ErrNoValue, x.a)
		}
		u, err := Decode(v, DecodeUint16)
		if err != nil {
			return bi, err
		}
		*x.dst = u
	}
	return bi, nil
}
