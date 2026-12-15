package dm

import "github.com/Domktorymysli/vclu-loom/tlv"

// SemanticTag is SemanticTagStruct (spec 7.19.2.46). The 1.4.2 data model XML
// has no global types, so it is written here in the shape loomgen generates.
type SemanticTag struct {
	MfgCode     Nullable[VendorID]         // field 0
	NamespaceID Namespace                  // field 1
	Tag         TagID                      // field 2
	Label       Optional[Nullable[string]] // field 3, conformance "MfgCode != NULL, O", not evaluated
}

// EncodeTLV writes s as a TLV structure with tag t.
func (s *SemanticTag) EncodeTLV(w *tlv.Writer, t tlv.Tag) error {
	w.StartStruct(t)
	if v, ok := s.MfgCode.Get(); ok {
		if err := PutUint(w, tlv.Context(0), v, 16, true); err != nil {
			return Field("MfgCode", err)
		}
	} else {
		w.Null(tlv.Context(0))
	}
	if err := PutUint(w, tlv.Context(1), s.NamespaceID, 8, false); err != nil {
		return Field("NamespaceID", err)
	}
	if err := PutUint(w, tlv.Context(2), s.Tag, 8, false); err != nil {
		return Field("Tag", err)
	}
	if o, ok := s.Label.Get(); ok {
		if v, ok := o.Get(); ok {
			w.String(tlv.Context(3), v)
		} else {
			w.Null(tlv.Context(3))
		}
	}
	w.End()
	return w.Err()
}

// DecodeTLV reads a TLV structure; r must be positioned on it.
func (s *SemanticTag) DecodeTLV(r *tlv.Reader) error {
	*s = SemanticTag{}
	if err := EnterStruct(r); err != nil {
		return err
	}
	var have uint8
	for {
		id, ok, err := NextField(r)
		if err != nil {
			return err
		}
		if !ok {
			break
		}
		switch id {
		case 0:
			if IsNull(r) {
				s.MfgCode = Null[VendorID]()
			} else {
				v, err := GetUint[VendorID](r, 16, true)
				if err != nil {
					return Field("MfgCode", err)
				}
				s.MfgCode = NonNull(v)
			}
			have |= 1
		case 1:
			v, err := GetUint[Namespace](r, 8, false)
			if err != nil {
				return Field("NamespaceID", err)
			}
			s.NamespaceID = v
			have |= 2
		case 2:
			v, err := GetUint[TagID](r, 8, false)
			if err != nil {
				return Field("Tag", err)
			}
			s.Tag = v
			have |= 4
		case 3:
			if IsNull(r) {
				s.Label = Some(Null[string]())
			} else {
				v, err := GetString(r)
				if err != nil {
					return Field("Label", err)
				}
				s.Label = Some(NonNull(v))
			}
		}
	}
	for i, name := range []string{"MfgCode", "NamespaceID", "Tag"} {
		if have&(1<<i) == 0 {
			return Field(name, ErrMissing)
		}
	}
	return nil
}
