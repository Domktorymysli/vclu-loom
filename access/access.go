// Package access implements Matter Access Control (spec 6.6): Access Control
// Entries with their validation rules, the privilege granting algorithm of
// 6.6.6 and a table of entries per fabric persisted through storage.
// matter.js counterpart: protocol/src/action/server (AccessControl). CONFORMANCE.md
// lists the official tests it passes.
//
// A Table is not safe for concurrent use: the node loop owns it.
package access

import (
	"errors"
	"slices"

	"github.com/Domktorymysli/vclu-loom/dm"
)

// Privilege is AccessControlEntryPrivilegeEnum (9.10.5.2).
type Privilege uint8

const (
	View       Privilege = 1
	ProxyView  Privilege = 2
	Operate    Privilege = 3
	Manage     Privilege = 4
	Administer Privilege = 5
)

// AuthMode is AccessControlEntryAuthModeEnum (9.10.5.1); None is the conceptual "no auth" of 6.6.6.3.
type AuthMode uint8

const (
	None  AuthMode = 0
	PASE  AuthMode = 1
	CASE  AuthMode = 2
	Group AuthMode = 3
)

// Target is AccessControlTargetStruct: absent fields are wildcards.
type Target struct {
	Cluster    dm.Optional[uint32]
	Endpoint   dm.Optional[uint16]
	DeviceType dm.Optional[uint32]
}

// Entry is an Access Control Entry (6.6.2). Empty Subjects or Targets are wildcards (6.6.2.2).
type Entry struct {
	FabricIndex uint8
	Privilege   Privilege
	AuthMode    AuthMode
	Subjects    []uint64
	Targets     []Target
}

func (e Entry) clone() Entry {
	e.Subjects = slices.Clone(e.Subjects)
	e.Targets = slices.Clone(e.Targets)
	return e
}

// SubjectDescriptor is the Incoming Subject Descriptor of 6.6.6.1.3.
type SubjectDescriptor struct {
	FabricIndex     uint8
	AuthMode        AuthMode
	Subject         uint64   // CASE source node ID, PASE passcode subject, group node ID
	CATs            []uint32 // CASE Authenticated Tags of the source
	IsCommissioning bool
}

// RequestPath is what a privilege is checked against.
type RequestPath struct {
	Endpoint uint16
	Cluster  uint32
}

// Subject identifier ranges (2.5.5, 6.6.2.1.2).
const (
	MaxOperationalNode uint64 = 0xFFFF_FFEF_FFFF_FFFF
	catPrefix          uint64 = 0xFFFF_FFFD_0000_0000
	pakePrefix         uint64 = 0xFFFF_FFFB_0000_0000
	groupPrefix        uint64 = 0xFFFF_FFFF_FFFF_0000
)

// CATSubject is the subject ID of a CASE Authenticated Tag (6.6.2.1.2).
func CATSubject(cat uint32) uint64 { return catPrefix | uint64(cat) }

// GroupSubject is the subject ID of a group.
func GroupSubject(group uint16) uint64 { return groupPrefix | uint64(group) }

// PASESubject is the subject ID of a passcode (key ID 0 is the default passcode).
func PASESubject(keyID uint16) uint64 { return pakePrefix | uint64(keyID) }

func isCAT(s uint64) bool { return s&0xFFFF_FFFF_0000_0000 == catPrefix }

// Errors of entry validation.
var (
	ErrInvalidEntry = errors.New("access: invalid entry")
	ErrFull         = errors.New("access: too many entries for the fabric")
	ErrIndex        = errors.New("access: no such entry")
)

// Validate applies the rules connectedhomeip's AccessControl enforces on every
// stored entry (6.6.2.1, 6.6.2.11, 9.10.5): a fabric, a known privilege and auth
// mode (no PASE entries), Administer only for CASE, subjects valid for the auth
// mode, targets with at least one field and not both an endpoint and a device type.
func (e Entry) Validate() error {
	if e.FabricIndex == 0 {
		return ErrInvalidEntry
	}
	if e.Privilege < View || e.Privilege > Administer {
		return ErrInvalidEntry
	}
	if e.AuthMode != CASE && e.AuthMode != Group {
		return ErrInvalidEntry
	}
	if e.Privilege == Administer && e.AuthMode != CASE {
		return ErrInvalidEntry
	}
	for _, s := range e.Subjects {
		ok := false
		switch e.AuthMode {
		case CASE:
			ok = s >= 1 && s <= MaxOperationalNode || isCAT(s) && s&0xFFFF != 0
		case Group:
			ok = s&0xFFFF_FFFF_FFFF_0000 == groupPrefix && s&0xFFFF != 0
		}
		if !ok {
			return ErrInvalidEntry
		}
	}
	for _, t := range e.Targets {
		c, hasC := t.Cluster.Get()
		ep, hasE := t.Endpoint.Get()
		dt, hasD := t.DeviceType.Get()
		if !hasC && !hasE && !hasD || hasE && hasD {
			return ErrInvalidEntry
		}
		if hasC && !validCluster(c) || hasE && ep == 0xFFFF || hasD && !validDeviceType(dt) {
			return ErrInvalidEntry
		}
	}
	return nil
}

// validCluster: standard 0x0000_0000-0x0000_7FFF, or manufacturer-specific
// 0xFC00-0xFFFE under a vendor prefix 0x0001-0xFFF4 (7.18.2, CHIP IsValidClusterId).
func validCluster(id uint32) bool {
	vendor, suffix := id>>16, id&0xFFFF
	if vendor == 0 {
		return suffix <= 0x7FFF
	}
	return vendor <= 0xFFF4 && suffix >= 0xFC00 && suffix <= 0xFFFE
}

// validDeviceType: suffix 0x0000-0xBFFF under any prefix but 0xFFFF (7.18.2).
func validDeviceType(id uint32) bool { return id>>16 != 0xFFFF && id&0xFFFF <= 0xBFFF }

// grants reports whether an entry privilege covers the requested one. As
// connectedhomeip, Administer also covers ProxyView; spec 6.6.6.2
// add_granted_privilege does not list it (CONFORMANCE.md).
func grants(entry, req Privilege) bool {
	switch entry {
	case View:
		return req == View
	case ProxyView:
		return req == View || req == ProxyView
	case Operate:
		return req == View || req == Operate
	case Manage:
		return req == View || req == Operate || req == Manage
	case Administer:
		return req >= View && req <= Administer
	}
	return false
}

func subjectMatches(acl, isd uint64) bool {
	if acl == isd {
		return true
	}
	return isCAT(acl) && isCAT(isd) && acl>>16 == isd>>16 && isd&0xFFFF >= acl&0xFFFF
}

// DeviceTypes reports whether an endpoint has a device type (for targets by device type).
type DeviceTypes func(endpoint uint16, deviceType uint32) bool

// Check is the privilege granting algorithm of 6.6.6.2 over entries, without
// access restrictions (no ARL: the Managed Device feature is not supported).
func Check(entries []Entry, sd SubjectDescriptor, p RequestPath, want Privilege, dt DeviceTypes) bool {
	if sd.AuthMode == PASE && sd.IsCommissioning {
		return true // implicit Administer over a commissioning PASE session (6.6.2.9)
	}
	subjects := []uint64{sd.Subject}
	for _, c := range sd.CATs {
		subjects = append(subjects, CATSubject(c))
	}
	for _, e := range entries {
		if e.FabricIndex == 0 || e.FabricIndex != sd.FabricIndex || e.AuthMode != sd.AuthMode {
			continue
		}
		if !grants(e.Privilege, want) {
			continue
		}
		if len(e.Subjects) > 0 && !slices.ContainsFunc(e.Subjects, func(a uint64) bool {
			return slices.ContainsFunc(subjects, func(s uint64) bool { return subjectMatches(a, s) })
		}) {
			continue
		}
		if len(e.Targets) > 0 && !slices.ContainsFunc(e.Targets, func(t Target) bool { return targetMatches(t, p, dt) }) {
			continue
		}
		return true
	}
	return false
}

func targetMatches(t Target, p RequestPath, dt DeviceTypes) bool {
	if c, ok := t.Cluster.Get(); ok && c != p.Cluster {
		return false
	}
	if e, ok := t.Endpoint.Get(); ok && e != p.Endpoint {
		return false
	}
	if d, ok := t.DeviceType.Get(); ok && (dt == nil || !dt(p.Endpoint, d)) {
		return false
	}
	return true
}
