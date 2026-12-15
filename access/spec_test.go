package access

import (
	"errors"
	"reflect"
	"testing"

	"github.com/Domktorymysli/vclu-loom/clusters/accesscontrol"
	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/storage"
)

// 6.6.2.1.2: CAT subject encoding examples.
func TestSpecCATSubjects(t *testing.T) {
	for cat, want := range map[uint32]uint64{0xFFFF_0001: 0xFFFF_FFFD_FFFF_0001, 0xAB12_0003: 0xFFFF_FFFD_AB12_0003, 0x071C_1074: 0xFFFF_FFFD_071C_1074} {
		if got := CATSubject(cat); got != want {
			t.Errorf("%08x: %016x", cat, got)
		}
	}
}

// 6.6.6.2 subject_matches: same CAT identifier, version at least the entry's.
func TestSpecCATVersion(t *testing.T) {
	es := []Entry{{FabricIndex: 1, Privilege: Operate, AuthMode: CASE, Subjects: []uint64{CATSubject(0xAB12_0003)}}}
	for cat, want := range map[uint32]bool{0xAB12_0002: false, 0xAB12_0003: true, 0xAB12_0004: true, 0xAB13_0003: false} {
		if got := Check(es, catSD(1, cat), RequestPath{1, 6}, Operate, nil); got != want {
			t.Errorf("%08x: %v", cat, got)
		}
	}
}

// 6.6.6.2 / 6.6.6.3: PASE gets Administer only as a commissioning subject; no entry grants PASE.
func TestSpecPASEImplicitAdminister(t *testing.T) {
	sd := paseSD(0, 0)
	if !Check(nil, sd, RequestPath{0, kAccessControlCluster}, Administer, nil) {
		t.Fatal("commissioning PASE denied")
	}
	sd.IsCommissioning = false
	if Check(nil, sd, RequestPath{0, kAccessControlCluster}, View, nil) {
		t.Fatal("PASE outside commissioning granted")
	}
	if Check(nil, SubjectDescriptor{}, RequestPath{}, View, nil) {
		t.Fatal("no auth granted")
	}
}

// 6.6.2.2 wildcards and 6.6.6.2: empty subjects and targets match everything of the auth mode and fabric.
func TestSpecWildcards(t *testing.T) {
	es := []Entry{{FabricIndex: 1, Privilege: View, AuthMode: CASE}}
	if !Check(es, caseSD(1, 5), RequestPath{7, 0x1234}, View, nil) {
		t.Fatal("wildcard entry denied")
	}
	if Check(es, groupSD(1, GroupSubject(1)), RequestPath{7, 0x1234}, View, nil) {
		t.Fatal("wildcard entry crossed auth modes")
	}
}

// Targets by device type use the resolver (6.6.6.2 endpoint_contains_device_type).
func TestSpecDeviceTypeTarget(t *testing.T) {
	es := []Entry{{FabricIndex: 1, Privilege: Operate, AuthMode: CASE, Targets: []Target{dt(0x0100)}}}
	onEp1 := func(e uint16, d uint32) bool { return e == 1 && d == 0x0100 }
	if !Check(es, caseSD(1, 5), RequestPath{1, 6}, Operate, onEp1) || Check(es, caseSD(1, 5), RequestPath{2, 6}, Operate, onEp1) {
		t.Fatal("device type target")
	}
}

// Entries persist per fabric and reload in order; limits of 9.10.6.3-5 apply.
func TestTablePersistenceAndLimits(t *testing.T) {
	st := storage.NewMemory()
	tb, _ := NewTable(Config{Store: st})
	for _, e := range entryData1[:4] {
		if e.FabricIndex == 1 {
			if _, err := tb.Create(e); err != nil {
				t.Fatal(err)
			}
		}
	}
	again, err := NewTable(Config{Store: st})
	if err != nil || !reflect.DeepEqual(again.Entries(), tb.Entries()) {
		t.Fatalf("%v %+v", err, again.Entries())
	}
	full := Entry{FabricIndex: 1, Privilege: View, AuthMode: CASE}
	for range DefaultEntriesPerFabric - len(tb.Fabric(1)) {
		if _, err := tb.Create(full); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := tb.Create(full); !errors.Is(err, ErrFull) {
		t.Fatalf("fifth entry: %v", err)
	}
	if _, err := tb.Create(Entry{FabricIndex: 2, Privilege: View, AuthMode: CASE, Subjects: []uint64{1, 2, 3, 4, 5}}); err == nil {
		t.Fatal("five subjects accepted")
	}
	if _, err := tb.Create(Entry{FabricIndex: 2, Privilege: View, AuthMode: CASE, Targets: []Target{ep(1), ep(2), ep(3), ep(4)}}); err == nil {
		t.Fatal("four targets accepted")
	}
	// Replace is all or nothing.
	before := tb.Entries()
	if err := tb.Replace(1, []Entry{full, {FabricIndex: 1}}); err == nil || !reflect.DeepEqual(tb.Entries(), before) {
		t.Fatal("bad replace changed the table")
	}
	if err := tb.Replace(1, nil); err != nil || len(tb.Fabric(1)) != 0 {
		t.Fatal(err)
	}
	if again, _ := NewTable(Config{Store: st}); len(again.Entries()) != 0 {
		t.Fatal("removal not persisted")
	}
}

// The cluster struct round-trips an entry; null and empty lists are both wildcards.
func TestStructConversion(t *testing.T) {
	for _, e := range entryData1 {
		if got := FromStruct(e.ToStruct(), e.FabricIndex); !reflect.DeepEqual(got, e) {
			t.Fatalf("%+v -> %+v", e, got)
		}
	}
}

// 9.10.5.6: a Group entry's subjects are Group IDs in the attribute; inside they are group
// node IDs, as CHIP's AclStorage Convert (TC_ACL_2_4 step 4 writes subjects 111, 222, ...).
func TestGroupSubjectsAreGroupIDs(t *testing.T) {
	s := accesscontrol.AccessControlEntryStruct{Privilege: accesscontrol.AccessControlEntryPrivilegeEnum(View),
		AuthMode: accesscontrol.AccessControlEntryAuthModeEnum(Group), Subjects: dm.NonNull([]dm.SubjectID{111, 0xFFFF})}
	e := FromStruct(s, 1)
	if err := e.Validate(); err != nil || e.Subjects[0] != GroupSubject(111) || e.Subjects[1] != GroupSubject(0xFFFF) {
		t.Fatalf("%v %x", err, e.Subjects)
	}
	back, _ := e.ToStruct().Subjects.Get()
	if len(back) != 2 || back[0] != 111 || back[1] != 0xFFFF {
		t.Fatalf("attribute subjects %v", back)
	}
	s.Subjects = dm.NonNull([]dm.SubjectID{0x10000})
	if FromStruct(s, 1).Validate() == nil {
		t.Fatal("a subject wider than a Group ID was accepted")
	}
}
