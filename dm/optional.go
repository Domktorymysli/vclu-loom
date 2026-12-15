// Package dm holds the Matter data model value types (spec 7.18, 7.19) and
// their TLV encoding (spec 10.3). Generated cluster packages build on it.
package dm

// Optional is a field that may be absent (spec 7.18.2). Absent fields are
// left out of the TLV structure. The zero value is absent.
type Optional[T any] struct {
	v       T
	present bool
}

// Some returns a present Optional.
func Some[T any](v T) Optional[T] { return Optional[T]{v: v, present: true} }

// Get returns the value and whether it is present.
func (o Optional[T]) Get() (T, bool) { return o.v, o.present }

// Present reports whether the field is present.
func (o Optional[T]) Present() bool { return o.present }

// Or returns the value, or def when absent.
func (o Optional[T]) Or(def T) T {
	if o.present {
		return o.v
	}
	return def
}

// Nullable is a field that may hold the null value (spec 7.18.1), encoded as
// a TLV null element. The zero value is null.
type Nullable[T any] struct {
	v   T
	set bool
}

// NonNull returns a Nullable holding v.
func NonNull[T any](v T) Nullable[T] { return Nullable[T]{v: v, set: true} }

// Null returns the null value.
func Null[T any]() Nullable[T] { return Nullable[T]{} }

// Get returns the value and false when null.
func (n Nullable[T]) Get() (T, bool) { return n.v, n.set }

// IsNull reports whether n is null.
func (n Nullable[T]) IsNull() bool { return !n.set }
