package access

import (
	"reflect"
	"testing"

	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/storage"
)

// Ports of connectedhomeip src/access/tests/TestAccessControl.cpp at 3e201930
// (vendored in third_party/connectedhomeip/im-tests). Data tables are transcribed
// with their line numbers; CHIP's global entry indices become the fabric-filtered
// indices of Table, which is what the Access Control cluster uses.

const (
	kOnOffCluster         = 0x0006
	kLevelControlCluster  = 0x0008
	kAccessControlCluster = 0x001F
	kColorControlCluster  = 0x0300
	kOperationalNodeId0   = 0x0123456789ABCDEF
	kOperationalNodeId1   = 0x1234567812345678
	kOperationalNodeId2   = 0x1122334455667788
	kOperationalNodeId3   = 0x1111111111111111
	kOperationalNodeId4   = 0x2222222222222222
	kOperationalNodeId5   = 0x3333333333333333
	kCASEAuthTag0         = 0x0001_0001
	kCASEAuthTag1         = 0x0002_0001
	kCASEAuthTag2         = 0xABCD_0002
	kCASEAuthTag3         = 0xABCD_0008
	kCASEAuthTag4         = 0xABCD_ABCD
)

var (
	kGroup2 = GroupSubject(2)
	kGroup4 = GroupSubject(4)
	kGroup6 = GroupSubject(6)
	kGroup8 = GroupSubject(8)
)

func cl(c uint32) Target             { return Target{Cluster: dm.Some(c)} }
func ep(e uint16) Target             { return Target{Endpoint: dm.Some(e)} }
func dt(d uint32) Target             { return Target{DeviceType: dm.Some(d)} }
func clEp(c uint32, e uint16) Target { return Target{Cluster: dm.Some(c), Endpoint: dm.Some(e)} }

// :98-121
var (
	authModes     = []AuthMode{CASE, Group}
	fabricIndexes = []uint8{1, 2, 3}
	privileges    = []Privilege{View, ProxyView, Operate, Manage, Administer}
	subjectsTable = [2][3]uint64{{kOperationalNodeId0, CATSubject(kCASEAuthTag1), CATSubject(kCASEAuthTag2)}, {kGroup4, kGroup6, kGroup8}}
	targets       = []Target{cl(kOnOffCluster), ep(3), clEp(kLevelControlCluster, 5)}
)

// :125-153
var validCaseSubjects = []uint64{
	0x0000_0000_0000_0001, 0x0000_0000_0000_0002, 0x0123_4567_89AB_CDEF, 0xFFFF_FFEF_FFFF_FFFE, 0xFFFF_FFEF_FFFF_FFFF,
	CATSubject(0x0000_0001), CATSubject(0x0000_0002), CATSubject(0x0000_FFFE), CATSubject(0x0000_FFFF),
	CATSubject(0x0001_0001), CATSubject(0x0001_0002), CATSubject(0x0001_FFFE), CATSubject(0x0001_FFFF),
	CATSubject(0xFFFE_0001), CATSubject(0xFFFE_0002), CATSubject(0xFFFE_FFFE), CATSubject(0xFFFE_FFFF),
	CATSubject(0xFFFF_0001), CATSubject(0xFFFF_0002), CATSubject(0xFFFF_FFFE), CATSubject(0xFFFF_FFFF),
}

// :155-169
var validGroupSubjects = []uint64{
	GroupSubject(0x0001), GroupSubject(0x0002), GroupSubject(0x7FFE), GroupSubject(0x7FFF), GroupSubject(0x8000),
	GroupSubject(0x8001), GroupSubject(0xFFFB), GroupSubject(0xFFFC), GroupSubject(0xFFFD), GroupSubject(0xFFFE), GroupSubject(0xFFFF),
}

// :171-178
var validPaseSubjects = []uint64{PASESubject(0x0000), PASESubject(0x0001), PASESubject(0xFFFE), PASESubject(0xFFFF)}

// :180-276
var invalidSubjects = func() []uint64 {
	out := []uint64{0}
	for p := uint64(0xFFFF_FFF0); p <= 0xFFFF_FFFA; p++ {
		out = append(out, p<<32, p<<32|1, p<<32|0xFFFF_FFFE, p<<32|0xFFFF_FFFF)
	}
	out = append(out,
		0xFFFF_FFFB_0001_0000, 0xFFFF_FFFB_0001_0001, 0xFFFF_FFFB_0001_FFFE, 0xFFFF_FFFB_0001_FFFF,
		0xFFFF_FFFB_FFFE_0000, 0xFFFF_FFFB_FFFE_0001, 0xFFFF_FFFB_FFFE_FFFE, 0xFFFF_FFFB_FFFE_FFFF,
		0xFFFF_FFFB_FFFF_0000, 0xFFFF_FFFB_FFFF_0001, 0xFFFF_FFFB_FFFF_FFFE, 0xFFFF_FFFB_FFFF_FFFF,
		0xFFFF_FFFC_0000_0000, 0xFFFF_FFFC_0000_0001, 0xFFFF_FFFC_FFFF_FFFE, 0xFFFF_FFFC_FFFF_FFFF,
		0xFFFF_FFFD_0000_0000, 0xFFFF_FFFD_0001_0000, 0xFFFF_FFFD_FFFE_0000, 0xFFFF_FFFD_FFFF_0000,
		0xFFFF_FFFE_0000_0000, 0xFFFF_FFFE_0000_0001, 0xFFFF_FFFE_FFFF_FFFE, 0xFFFF_FFFE_FFFF_FFFF,
		0xFFFF_FFFF_0000_0000, 0xFFFF_FFFF_0000_0001, 0xFFFF_FFFF_FFFE_FFFE, 0xFFFF_FFFF_FFFE_FFFF,
		0xFFFF_FFFF_FFFF_0000,
	)
	return out
}()

// :278-300
var validClusters = []uint32{
	0x0000_0000, 0x0000_0001, 0x0000_7FFE, 0x0000_7FFF,
	0x0001_FC00, 0x0001_FC01, 0x0001_FFFD, 0x0001_FFFE,
	0xFFF1_FC00, 0xFFF1_FC01, 0xFFF1_FFFD, 0xFFF1_FFFE,
	0xFFF4_FC00, 0xFFF4_FC01, 0xFFF4_FFFD, 0xFFF4_FFFE,
}

// :302-376
var invalidClusters = []uint32{
	0x0000_8000, 0x0000_8001, 0x0000_FBFE, 0x0000_FBFF, 0x0000_FC00, 0x0000_FC01, 0x0000_FFFD, 0x0000_FFFE, 0x0000_FFFF,
	0x0001_0000, 0x0001_0001, 0x0001_7FFE, 0x0001_7FFF, 0x0001_8000, 0x0001_8001, 0x0001_FBFE, 0x0001_FBFF, 0x0001_FFFF,
	0xFFF4_0000, 0xFFF4_0001, 0xFFF4_7FFE, 0xFFF4_7FFF, 0xFFF4_8000, 0xFFF4_8001, 0xFFF4_FBFE, 0xFFF4_FBFF, 0xFFF4_FFFF,
	0xFFFD_0000, 0xFFFD_0001, 0xFFFD_7FFE, 0xFFFD_7FFF, 0xFFFD_8000, 0xFFFD_8001, 0xFFFD_FBFE, 0xFFFD_FBFF,
	0xFFFD_FC00, 0xFFFD_FC01, 0xFFFD_FFFD, 0xFFFD_FFFE, 0xFFFD_FFFF,
	0xFFFE_0000, 0xFFFE_0001, 0xFFFE_7FFE, 0xFFFE_7FFF, 0xFFFE_8000, 0xFFFE_8001, 0xFFFE_FBFE, 0xFFFE_FBFF,
	0xFFFE_FC00, 0xFFFE_FC01, 0xFFFE_FFFD, 0xFFFE_FFFE, 0xFFFE_FFFF,
	0xFFFF_0000, 0xFFFF_0001, 0xFFFF_7FFE, 0xFFFF_7FFF, 0xFFFF_8000, 0xFFFF_8001, 0xFFFF_FBFE, 0xFFFF_FBFF,
	0xFFFF_FC00, 0xFFFF_FC01, 0xFFFF_FFFD, 0xFFFF_FFFE, 0xFFFF_FFFF,
}

// :378-391
var (
	validEndpoints   = []uint16{0x0000, 0x0001, 0xFFFD, 0xFFFE}
	invalidEndpoints = []uint16{0xFFFF}
)

// :393-415
var validDeviceTypes = []uint32{
	0x0000_0000, 0x0000_0001, 0x0000_BFFE, 0x0000_BFFF, 0x0001_0000, 0x0001_0001, 0x0001_BFFE, 0x0001_BFFF,
	0xFFFD_0000, 0xFFFD_0001, 0xFFFD_BFFE, 0xFFFD_BFFF, 0xFFFE_0000, 0xFFFE_0001, 0xFFFE_BFFE, 0xFFFE_BFFF,
}

// :417-445
var invalidDeviceTypes = []uint32{
	0x0000_C000, 0x0000_C001, 0x0000_FFFD, 0x0000_FFFE, 0x0000_FFFF,
	0x0001_C000, 0x0001_C001, 0x0001_FFFD, 0x0001_FFFE, 0x0001_FFFF,
	0xFFFE_C000, 0xFFFE_C001, 0xFFFE_FFFD, 0xFFFE_FFFE, 0xFFFE_FFFF,
	0xFFFF_0000, 0xFFFF_0001, 0xFFFF_BFFE, 0xFFFF_BFFF, 0xFFFF_C000, 0xFFFF_C001, 0xFFFF_FFFD, 0xFFFF_FFFE, 0xFFFF_FFFF,
}

// entryData1 (:959-1019): 4 entries of fabric 1, 5 of fabric 2.
var entryData1 = []Entry{
	{FabricIndex: 1, Privilege: Administer, AuthMode: CASE, Subjects: []uint64{kOperationalNodeId3}},
	{FabricIndex: 1, Privilege: View, AuthMode: CASE},
	{FabricIndex: 2, Privilege: Administer, AuthMode: CASE, Subjects: []uint64{kOperationalNodeId4}},
	{FabricIndex: 1, Privilege: Operate, AuthMode: CASE, Targets: []Target{cl(kOnOffCluster)}},
	{FabricIndex: 2, Privilege: Manage, AuthMode: CASE, Subjects: []uint64{kOperationalNodeId5}, Targets: []Target{clEp(kOnOffCluster, 2)}},
	{FabricIndex: 2, Privilege: ProxyView, AuthMode: Group, Subjects: []uint64{kGroup2},
		Targets: []Target{clEp(kLevelControlCluster, 1), cl(kOnOffCluster), ep(2)}},
	{FabricIndex: 1, Privilege: Administer, AuthMode: CASE, Subjects: []uint64{CATSubject(kCASEAuthTag0)}},
	{FabricIndex: 2, Privilege: Manage, AuthMode: CASE, Subjects: []uint64{CATSubject(kCASEAuthTag3), CATSubject(kCASEAuthTag1)}, Targets: []Target{cl(kOnOffCluster)}},
	{FabricIndex: 2, Privilege: Operate, AuthMode: CASE, Subjects: []uint64{CATSubject(kCASEAuthTag4), CATSubject(kCASEAuthTag1)}, Targets: []Target{cl(kLevelControlCluster)}},
}

type checkData struct {
	sd    SubjectDescriptor
	path  RequestPath
	priv  Privilege
	allow bool
}

func caseSD(fabric uint8, node uint64) SubjectDescriptor {
	return SubjectDescriptor{FabricIndex: fabric, AuthMode: CASE, Subject: node}
}

func catSD(fabric uint8, cats ...uint32) SubjectDescriptor {
	return SubjectDescriptor{FabricIndex: fabric, AuthMode: CASE, CATs: cats}
}

func paseSD(fabric uint8, key uint16) SubjectDescriptor {
	return SubjectDescriptor{FabricIndex: fabric, AuthMode: PASE, Subject: PASESubject(key), IsCommissioning: true}
}

func groupSD(fabric uint8, s uint64) SubjectDescriptor {
	return SubjectDescriptor{FabricIndex: fabric, AuthMode: Group, Subject: s}
}

// checkData1 (:1033-1291).
var checkData1 = []checkData{
	// implicit PASE
	{paseSD(0, 0), RequestPath{2, 1}, Administer, true},
	{paseSD(1, 0), RequestPath{4, 3}, Administer, true},
	{paseSD(2, 0), RequestPath{6, 5}, Administer, true},
	{paseSD(2, 1), RequestPath{6, 5}, Administer, true},
	{paseSD(3, 3), RequestPath{8, 7}, Administer, true},
	// entry 0
	{caseSD(1, kOperationalNodeId3), RequestPath{0, kAccessControlCluster}, Administer, true},
	{caseSD(1, kOperationalNodeId3), RequestPath{2, 1}, Manage, true},
	{caseSD(1, kOperationalNodeId3), RequestPath{4, 3}, Operate, true},
	{caseSD(1, kOperationalNodeId3), RequestPath{6, 5}, View, true},
	{caseSD(1, kOperationalNodeId3), RequestPath{8, 7}, ProxyView, true},
	{caseSD(2, kOperationalNodeId3), RequestPath{2, 1}, Administer, false},
	{groupSD(1, kOperationalNodeId3), RequestPath{2, 1}, Administer, false},
	{caseSD(1, kOperationalNodeId4), RequestPath{2, 1}, Administer, false},
	// entry 1
	{caseSD(1, kOperationalNodeId1), RequestPath{13, 11}, View, true},
	{caseSD(1, kOperationalNodeId1), RequestPath{13, 11}, Operate, false},
	{caseSD(2, kOperationalNodeId1), RequestPath{13, 11}, View, false},
	{groupSD(1, kOperationalNodeId1), RequestPath{13, 11}, View, false},
	// entry 2
	{caseSD(2, kOperationalNodeId4), RequestPath{0, kAccessControlCluster}, Administer, true},
	{caseSD(2, kOperationalNodeId4), RequestPath{2, 1}, Manage, true},
	{caseSD(2, kOperationalNodeId4), RequestPath{4, 3}, Operate, true},
	{caseSD(2, kOperationalNodeId4), RequestPath{6, 5}, View, true},
	{caseSD(2, kOperationalNodeId4), RequestPath{8, 7}, ProxyView, true},
	{caseSD(1, kOperationalNodeId4), RequestPath{2, 1}, Administer, false},
	{groupSD(2, kOperationalNodeId4), RequestPath{2, 1}, Administer, false},
	{caseSD(2, kOperationalNodeId3), RequestPath{2, 1}, Administer, false},
	// entry 3
	{caseSD(1, kOperationalNodeId1), RequestPath{11, kOnOffCluster}, Operate, true},
	{caseSD(1, kOperationalNodeId2), RequestPath{13, kOnOffCluster}, Operate, true},
	{caseSD(2, kOperationalNodeId1), RequestPath{11, kOnOffCluster}, Operate, false},
	{caseSD(1, kOperationalNodeId1), RequestPath{11, 123}, Operate, false},
	{caseSD(1, kOperationalNodeId1), RequestPath{11, kOnOffCluster}, Manage, false},
	// entry 4
	{caseSD(2, kOperationalNodeId5), RequestPath{2, kOnOffCluster}, Manage, true},
	{caseSD(1, kOperationalNodeId5), RequestPath{2, kOnOffCluster}, Manage, false},
	{groupSD(2, kOperationalNodeId5), RequestPath{2, kOnOffCluster}, Manage, false},
	{caseSD(2, kOperationalNodeId3), RequestPath{2, kOnOffCluster}, Manage, false},
	{caseSD(2, kOperationalNodeId5), RequestPath{2, kLevelControlCluster}, Manage, false},
	{caseSD(2, kOperationalNodeId5), RequestPath{1, kOnOffCluster}, Manage, false},
	{caseSD(2, kOperationalNodeId5), RequestPath{2, kOnOffCluster}, Administer, false},
	// entry 5
	{groupSD(2, kGroup2), RequestPath{1, kLevelControlCluster}, ProxyView, true},
	{groupSD(2, kGroup2), RequestPath{3, kOnOffCluster}, ProxyView, true},
	{groupSD(2, kGroup2), RequestPath{2, kColorControlCluster}, ProxyView, true},
	{groupSD(1, kGroup2), RequestPath{1, kLevelControlCluster}, ProxyView, false},
	{caseSD(2, kGroup2), RequestPath{1, kLevelControlCluster}, ProxyView, false},
	{groupSD(2, kGroup4), RequestPath{1, kLevelControlCluster}, ProxyView, false},
	{groupSD(2, kGroup2), RequestPath{1, kColorControlCluster}, ProxyView, false},
	{groupSD(2, kGroup2), RequestPath{1, kColorControlCluster}, ProxyView, false},
	{groupSD(2, kGroup2), RequestPath{3, kLevelControlCluster}, ProxyView, false},
	{groupSD(2, kGroup2), RequestPath{1, kLevelControlCluster}, Operate, false},
	// entry 6
	{catSD(2, kCASEAuthTag0), RequestPath{1, kLevelControlCluster}, Operate, false},
	{catSD(1, kCASEAuthTag0), RequestPath{1, kLevelControlCluster}, Operate, true},
	{catSD(1, kCASEAuthTag1), RequestPath{1, kLevelControlCluster}, Operate, false},
	// entry 7
	{catSD(2, kCASEAuthTag0), RequestPath{1, kOnOffCluster}, Operate, false},
	{catSD(2, kCASEAuthTag0, kCASEAuthTag2), RequestPath{1, kOnOffCluster}, Operate, false},
	{catSD(2, kCASEAuthTag0, kCASEAuthTag3), RequestPath{1, kOnOffCluster}, Operate, true},
	{catSD(2, kCASEAuthTag0, kCASEAuthTag4), RequestPath{1, kOnOffCluster}, Manage, true},
	// entry 8
	{catSD(2, kCASEAuthTag0, kCASEAuthTag3), RequestPath{1, kLevelControlCluster}, Operate, false},
	{catSD(2, kCASEAuthTag0, kCASEAuthTag4), RequestPath{2, kLevelControlCluster}, Operate, true},
	{catSD(2, kCASEAuthTag1), RequestPath{2, kLevelControlCluster}, Operate, true},
}

func loaded(t *testing.T, es []Entry) *Table {
	t.Helper()
	tb, err := NewTable(Config{Store: storage.NewMemory(), EntriesPerFabric: 16})
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range es {
		if _, err := tb.Create(e); err != nil {
			t.Fatalf("%+v: %v", e, err)
		}
	}
	return tb
}

func TestCHIPCheck(t *testing.T) { // TestCheck (:1979)
	tb := loaded(t, entryData1)
	for i, c := range checkData1 {
		if got := tb.Check(c.sd, c.path, c.priv); got != c.allow {
			t.Errorf("checkData1[%d] %+v: got %v", i, c, got)
		}
	}
}

func TestCHIPMetaAndCreateRead(t *testing.T) { // MetaTest (:1328), TestCreateReadEntry (:1993)
	tb := loaded(t, entryData1)
	if !reflect.DeepEqual(tb.Entries(), entryData1) {
		t.Fatalf("%+v", tb.Entries())
	}
	if err := tb.Delete(1, 3); err != nil {
		t.Fatal(err)
	}
	if reflect.DeepEqual(tb.Entries(), entryData1) {
		t.Fatal("delete changed nothing")
	}
	for i := range entryData1 {
		tb := loaded(t, entryData1[:i+1])
		if !reflect.DeepEqual(tb.Entries(), entryData1[:i+1]) {
			t.Fatalf("%d: %+v", i, tb.Entries())
		}
	}
}

func valid(t *testing.T, e Entry) {
	t.Helper()
	tb := loaded(t, nil)
	if _, err := tb.Create(e); err != nil {
		t.Errorf("valid entry refused %+v: %v", e, err)
	}
}

func invalid(t *testing.T, e Entry) {
	t.Helper()
	tb := loaded(t, []Entry{{FabricIndex: 1, Privilege: View, AuthMode: CASE}})
	if _, err := tb.Create(e); err == nil {
		t.Errorf("invalid entry created %+v", e)
	}
	if err := tb.Update(1, 0, e); err == nil && e.FabricIndex == 1 {
		t.Errorf("invalid entry updated %+v", e)
	}
	if err := tb.Replace(e.FabricIndex, []Entry{e}); err == nil {
		t.Errorf("invalid entry replaced %+v", e)
	}
}

func TestCHIPValidateAuthModeSubject(t *testing.T) { // TestAclValidateAuthModeSubject (:1336)
	base := Entry{FabricIndex: 1, Privilege: View, Targets: []Target{cl(kOnOffCluster)}}
	with := func(m AuthMode, s ...uint64) Entry { e := base; e.AuthMode, e.Subjects = m, s; return e }
	valid(t, with(CASE))
	valid(t, with(Group))
	for _, s := range validCaseSubjects {
		valid(t, with(CASE, s))
		invalid(t, with(Group, s))
		invalid(t, with(PASE, s))
		invalid(t, with(None, s))
	}
	for _, s := range validGroupSubjects {
		valid(t, with(Group, s))
		invalid(t, with(CASE, s))
		invalid(t, with(PASE, s))
		invalid(t, with(None, s))
	}
	for _, s := range validPaseSubjects {
		invalid(t, with(PASE, s))
		invalid(t, with(CASE, s))
		invalid(t, with(Group, s))
		invalid(t, with(None, s))
	}
	for _, s := range invalidSubjects {
		invalid(t, with(CASE, s))
		invalid(t, with(Group, s))
		invalid(t, with(PASE, s))
		invalid(t, with(None, s))
	}
	invalid(t, with(PASE))
	invalid(t, with(None))
}

func TestCHIPValidateFabricIndex(t *testing.T) { // TestAclValidateFabricIndex (:1519)
	for _, f := range fabricIndexes {
		valid(t, Entry{FabricIndex: f, Privilege: View, AuthMode: CASE, Subjects: []uint64{kOperationalNodeId0}, Targets: []Target{cl(kOnOffCluster)}})
	}
	invalid(t, Entry{FabricIndex: 0, Privilege: View, AuthMode: CASE, Subjects: []uint64{kOperationalNodeId0}, Targets: []Target{cl(kOnOffCluster)}})
}

func TestCHIPValidatePrivilege(t *testing.T) { // TestAclValidatePrivilege (:1555)
	for _, p := range privileges {
		valid(t, Entry{FabricIndex: 1, Privilege: p, AuthMode: CASE, Subjects: []uint64{kOperationalNodeId0}, Targets: []Target{cl(kOnOffCluster)}})
	}
	invalid(t, Entry{FabricIndex: 1, Privilege: Administer, AuthMode: Group, Subjects: []uint64{kGroup4}, Targets: []Target{cl(kOnOffCluster)}})
}

func TestCHIPValidateTarget(t *testing.T) { // TestAclValidateTarget (:1593)
	with := func(x Target) Entry {
		return Entry{FabricIndex: 1, Privilege: View, AuthMode: CASE, Subjects: []uint64{kOperationalNodeId0}, Targets: []Target{x}}
	}
	for _, c := range validClusters {
		valid(t, with(cl(c)))
		for _, e := range validEndpoints {
			valid(t, with(clEp(c, e)))
		}
		for _, d := range validDeviceTypes {
			valid(t, with(Target{Cluster: dm.Some(c), DeviceType: dm.Some(d)}))
		}
	}
	for _, e := range validEndpoints {
		valid(t, with(ep(e)))
		for _, d := range validDeviceTypes {
			invalid(t, with(Target{Endpoint: dm.Some(e), DeviceType: dm.Some(d)}))
			invalid(t, with(Target{Cluster: dm.Some[uint32](kOnOffCluster), Endpoint: dm.Some(e), DeviceType: dm.Some(d)}))
		}
	}
	for _, d := range validDeviceTypes {
		valid(t, with(dt(d)))
	}
	invalid(t, with(Target{}))
	for _, c := range invalidClusters {
		invalid(t, with(cl(c)))
		invalid(t, with(clEp(c, 1)))
	}
	for _, e := range invalidEndpoints {
		invalid(t, with(ep(e)))
		invalid(t, with(clEp(kOnOffCluster, e)))
	}
	for _, d := range invalidDeviceTypes {
		invalid(t, with(dt(d)))
		invalid(t, with(Target{Cluster: dm.Some[uint32](kOnOffCluster), DeviceType: dm.Some(d)}))
	}
}

func TestCHIPDeleteEntry(t *testing.T) { // TestDeleteEntry (:2002)
	// Every run of entries of one fabric deleted from every position.
	for _, f := range []uint8{1, 2} {
		own := loaded(t, entryData1).Fabric(f)
		for pos := range own {
			for count := len(own) - pos; count > 0; count-- {
				tb := loaded(t, entryData1)
				for range count {
					if err := tb.Delete(f, pos); err != nil {
						t.Fatal(err)
					}
				}
				want := append(append([]Entry{}, own[:pos]...), own[pos+count:]...)
				if got := tb.Fabric(f); len(got) != len(want) || (len(want) > 0 && !reflect.DeepEqual(got, want)) {
					t.Fatalf("fabric %d pos %d count %d: %+v", f, pos, count, got)
				}
			}
		}
	}
	// Fabric removal (:2027).
	tb := loaded(t, entryData1)
	if err := tb.RemoveFabric(1); err != nil {
		t.Fatal(err)
	}
	if len(tb.Fabric(2)) != 5 || len(tb.Entries()) != 5 {
		t.Fatal("fabric 1 removal")
	}
	_ = tb.RemoveFabric(2)
	if len(tb.Entries()) != 0 {
		t.Fatal("fabric 2 removal")
	}
}

func TestCHIPFabricFilteredCreateEntry(t *testing.T) { // TestFabricFilteredCreateEntry (:2047)
	expected := [3][9]int{{0, 1, 2, 2, 3, 3, 3, 4, 4}, {0, 0, 0, 1, 1, 2, 3, 3, 4}, {0, 0, 0, 0, 0, 0, 0, 0, 0}}
	for fi, f := range fabricIndexes {
		for count := range entryData1 {
			tb := loaded(t, entryData1[:count])
			i, err := tb.Create(Entry{FabricIndex: f, Privilege: View, AuthMode: CASE})
			if err != nil || i != expected[fi][count] {
				t.Fatalf("fabric %d count %d: %d %v", f, count, i, err)
			}
		}
	}
}

func TestCHIPFabricFilteredReadEntry(t *testing.T) { // TestFabricFilteredReadEntry (:2078)
	const illegal = -1
	expected := [3][6]int{{0, 1, 3, 6, illegal, illegal}, {2, 4, 5, 7, 8, illegal}, {illegal, illegal, illegal, illegal, illegal, illegal}}
	tb := loaded(t, entryData1)
	for fi, f := range fabricIndexes {
		for i := range 6 {
			e, err := tb.Read(f, i)
			if want := expected[fi][i]; want == illegal {
				if err == nil {
					t.Fatalf("fabric %d index %d read", f, i)
				}
			} else if err != nil || !reflect.DeepEqual(e, entryData1[want]) {
				t.Fatalf("fabric %d index %d: %+v %v", f, i, e, err)
			}
		}
	}
}

func TestCHIPSubjectsTargets(t *testing.T) { // TestSubjectsTargets (:2543)
	es := []Entry{
		{FabricIndex: 1, Privilege: Administer, AuthMode: CASE, Targets: []Target{cl(1)}},
		{FabricIndex: 2, Privilege: Manage, AuthMode: CASE, Subjects: []uint64{kOperationalNodeId1}, Targets: []Target{ep(2)}},
		{FabricIndex: 3, Privilege: Operate, AuthMode: Group, Subjects: []uint64{kGroup2}, Targets: []Target{cl(2)}},
		{FabricIndex: 11, Privilege: ProxyView, AuthMode: CASE, Subjects: []uint64{0x11111111AAAAAAAA, 0x22222222BBBBBBBB, 0x33333333CCCCCCCC},
			Targets: []Target{clEp(11, 22), clEp(33, 44), clEp(0xAAAAFC01, 0x6666)}},
	}
	tb := loaded(t, es)
	if !reflect.DeepEqual(tb.Entries(), es) {
		t.Fatalf("%+v", tb.Entries())
	}
}

func TestCHIPUpdateEntry(t *testing.T) { // TestUpdateEntry (:2704), within each entry's fabric
	tb := loaded(t, entryData1)
	data := tb.Entries()
	for i, e := range data {
		pos := 0
		for _, x := range data[:i] {
			if x.FabricIndex == e.FabricIndex {
				pos++
			}
		}
		m := authModes[i%len(authModes)]
		p := privileges[i%(len(privileges)-1)]
		u := Entry{FabricIndex: e.FabricIndex, Privilege: p, AuthMode: m,
			Subjects: []uint64{subjectsTable[i%len(authModes)][i%3]}, Targets: []Target{targets[i%len(targets)]}}
		if err := tb.Update(e.FabricIndex, pos, u); err != nil {
			t.Fatalf("%d: %v", i, err)
		}
		data[i] = u
		if !reflect.DeepEqual(tb.Entries(), data) {
			t.Fatalf("%d: %+v", i, tb.Entries())
		}
	}
}
