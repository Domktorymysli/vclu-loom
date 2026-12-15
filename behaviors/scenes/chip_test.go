package scenes

// Ports of connectedhomeip src/app/clusters/scenes-server/tests/TestScenesManagementCluster.cpp
// (commit 3e201930, vendored in third_party/connectedhomeip/app-cluster-tests). CHIP's mock
// group provider makes kTestGroupId exist; here only group 0 exists, so those cases run on
// group 0 and "group not on the endpoint" is any other group. Each test names the CHIP line.

import (
	"errors"
	"testing"

	"github.com/Domktorymysli/vclu-loom/behaviors/levelcontrol"
	"github.com/Domktorymysli/vclu-loom/behaviors/onoff"
	oo "github.com/Domktorymysli/vclu-loom/clusters/onoff"
	sm "github.com/Domktorymysli/vclu-loom/clusters/scenesmanagement"
	"github.com/Domktorymysli/vclu-loom/dm"
	et "github.com/Domktorymysli/vclu-loom/endpoint/endpointtest"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/storage"
)

const scene1 = 1

type fixture struct {
	t     *testing.T
	s     *Server
	oo    *onoff.Server
	store storage.Store
}

func newFixture(t *testing.T, store storage.Store) *fixture {
	env, _, _ := et.Env(store)
	f := &fixture{t: t, s: New(env, Config{}), store: env.Store}
	f.oo = onoff.New(env, onoff.Config{Lighting: true})
	f.s.Handle(f.oo)
	f.s.Handle(levelcontrol.New(env, levelcontrol.Config{Lighting: true, OnOff: f.oo, OnOffFeature: true}))
	return f
}

func (f *fixture) invoke(fabric uint8, cmd sm.CommandID, req im.Encoder) (im.Response, error) {
	f.t.Helper()
	return et.InvokeAs(f.s, fabric, uint32(cmd), req)
}

func (f *fixture) add(fabric uint8, g dm.GroupID, id uint8, name string, ms uint32, efs ...sm.ExtensionFieldSetStruct) im.Status {
	f.t.Helper()
	res, err := f.invoke(fabric, sm.CommandAddScene, &sm.AddSceneRequest{GroupID: g, SceneID: id, TransitionTime: ms, SceneName: name, ExtensionFieldSetStructs: efs})
	if err != nil {
		f.t.Fatal(err)
	}
	r := res.Fields.(*sm.AddSceneResponse)
	if r.GroupID != g || r.SceneID != id {
		f.t.Errorf("AddScene response IDs %d/%d", r.GroupID, r.SceneID)
	}
	return im.Status(r.Status)
}

func (f *fixture) mustAdd(fabric uint8, g dm.GroupID, id uint8, name string, ms uint32, efs ...sm.ExtensionFieldSetStruct) {
	f.t.Helper()
	if st := f.add(fabric, g, id, name, ms, efs...); st != im.Success {
		f.t.Fatalf("AddScene %d/%d: %v", g, id, st)
	}
}

func (f *fixture) view(fabric uint8, g dm.GroupID, id uint8) *sm.ViewSceneResponse {
	f.t.Helper()
	res, err := f.invoke(fabric, sm.CommandViewScene, &sm.ViewSceneRequest{GroupID: g, SceneID: id})
	if err != nil {
		f.t.Fatal(err)
	}
	return res.Fields.(*sm.ViewSceneResponse)
}

func (f *fixture) count(fabric uint8) uint8 {
	return uint8(len(f.s.state(fabric).scenes))
}

func onOffSet(v uint8) sm.ExtensionFieldSetStruct {
	return sm.ExtensionFieldSetStruct{ClusterID: dm.ClusterID(oo.ID),
		AttributeValueList: []sm.AttributeValuePairStruct{{AttributeID: 0, ValueUnsigned8: dm.Some(v)}}}
}

// TestScenesManagementCluster.cpp:476 AddSceneCommandUnsupportedOnOffAttribute, :508 _OnOffAttributeSuccess.
func TestCHIPAddSceneOnOff(t *testing.T) {
	f := newFixture(t, nil)
	bad := sm.ExtensionFieldSetStruct{ClusterID: dm.ClusterID(oo.ID),
		AttributeValueList: []sm.AttributeValuePairStruct{{AttributeID: 0x4011, ValueUnsigned16: dm.Some[uint16](1)}}}
	if st := f.add(1, 0, scene1, "OnOffScene", 0, bad); st != im.UnsupportedAttribute {
		t.Errorf("unsupported attribute: %v", st)
	}
	if st := f.add(1, 0, scene1, "OnOffScene", 0, onOffSet(1)); st != im.Success {
		t.Fatalf("OnOff set: %v", st)
	}
	v := f.view(1, 0, scene1)
	efs, _ := v.ExtensionFieldSetStructs.Get()
	if len(efs) != 1 || efs[0].ClusterID != dm.ClusterID(oo.ID) || efs[0].AttributeValueList[0].ValueUnsigned8.Or(0) != 1 || f.oo.OnOff() {
		t.Errorf("stored %+v", efs)
	}
}

// TestScenesManagementCluster.cpp:554 AttributesTest, :1097 AcceptedCommandsWithCopySceneTest.
func TestCHIPMetadata(t *testing.T) {
	f := newFixture(t, nil)
	if got := et.AttributeIDs(f.s); !et.SameSet(got, []uint32{1, 2}) {
		t.Errorf("attributes %v", got)
	}
	if got := et.CommandIDs(f.s); !et.SameSet(got, []uint32{0, 1, 2, 3, 4, 5, 6, 0x40}) {
		t.Errorf("commands %v", got)
	}
}

// TestScenesManagementCluster.cpp:563 AddSceneCommandSuccess, :580 _ModifyExistingScene, :633 ViewSceneCommandSuccess.
func TestCHIPAddView(t *testing.T) {
	f := newFixture(t, nil)
	if f.add(1, 0, scene1, "InitialSceneName", 50) != im.Success || f.add(1, 0, scene1, "ModifiedName", 150) != im.Success {
		t.Fatal("AddScene")
	}
	v := f.view(1, 0, scene1)
	if im.Status(v.Status) != im.Success || v.TransitionTime.Or(0) != 150 || v.SceneName.Or("") != "ModifiedName" || f.count(1) != 1 {
		t.Errorf("view %+v", v)
	}
}

// TestScenesManagementCluster.cpp:609 AddSceneCommandInvalidGroupID, :783 RemoveAllScenesInvalidGroupID,
// :866 GetSceneMembershipInvalidGroupID, :1074 CopySceneInvalidGroupID.
func TestCHIPInvalidGroup(t *testing.T) {
	f := newFixture(t, nil)
	if st := f.add(1, 0x0102, scene1, "InvalidGScene", 100); st != im.InvalidCommand {
		t.Errorf("AddScene: %v", st)
	}
	res, _ := f.invoke(1, sm.CommandRemoveAllScenes, &sm.RemoveAllScenesRequest{GroupID: 0x0102})
	if im.Status(res.Fields.(*sm.RemoveAllScenesResponse).Status) != im.InvalidCommand {
		t.Error("RemoveAllScenes")
	}
	res, _ = f.invoke(1, sm.CommandGetSceneMembership, &sm.GetSceneMembershipRequest{GroupID: 0x0102})
	if m := res.Fields.(*sm.GetSceneMembershipResponse); im.Status(m.Status) != im.InvalidCommand || m.SceneList.Present() {
		t.Error("GetSceneMembership")
	}
	res, _ = f.invoke(1, sm.CommandCopyScene, &sm.CopySceneRequest{GroupIdentifierFrom: 0x0102, SceneIdentifierFrom: 1})
	if im.Status(res.Fields.(*sm.CopySceneResponse).Status) != im.InvalidCommand {
		t.Error("CopyScene")
	}
}

// TestScenesManagementCluster.cpp:703 RemoveSceneCommandSuccess, :729 RemoveAllScenesCommandSuccess,
// :1144 ViewSceneCommandNotFound, :1159 RemoveSceneCommandNotFound.
func TestCHIPRemove(t *testing.T) {
	f := newFixture(t, nil)
	f.mustAdd(1, 0, 1, "a", 0)
	f.mustAdd(1, 0, 2, "b", 0)
	res, _ := f.invoke(1, sm.CommandRemoveScene, &sm.RemoveSceneRequest{GroupID: 0, SceneID: 1})
	if im.Status(res.Fields.(*sm.RemoveSceneResponse).Status) != im.Success || f.count(1) != 1 {
		t.Error("RemoveScene")
	}
	if v := f.view(1, 0, 1); im.Status(v.Status) != im.NotFound || v.SceneName.Present() {
		t.Error("ViewScene of a removed scene")
	}
	res, _ = f.invoke(1, sm.CommandRemoveScene, &sm.RemoveSceneRequest{GroupID: 0, SceneID: 1})
	if im.Status(res.Fields.(*sm.RemoveSceneResponse).Status) != im.NotFound {
		t.Error("RemoveScene not found")
	}
	res, _ = f.invoke(1, sm.CommandRemoveAllScenes, &sm.RemoveAllScenesRequest{GroupID: 0})
	if im.Status(res.Fields.(*sm.RemoveAllScenesResponse).Status) != im.Success || f.count(1) != 0 {
		t.Error("RemoveAllScenes")
	}
}

// TestScenesManagementCluster.cpp:803 GetSceneMembershipCommandSuccess.
func TestCHIPMembership(t *testing.T) {
	f := newFixture(t, nil)
	f.mustAdd(1, 0, 1, "a", 0)
	f.mustAdd(1, 0, 2, "b", 0)
	res, _ := f.invoke(1, sm.CommandGetSceneMembership, &sm.GetSceneMembershipRequest{GroupID: 0})
	m := res.Fields.(*sm.GetSceneMembershipResponse)
	list, _ := m.SceneList.Get()
	if c, _ := m.Capacity.Get(); im.Status(m.Status) != im.Success || len(list) != 2 || c != uint8(f.s.perFabric()-2) {
		t.Errorf("%+v", m)
	}
}

// TestScenesManagementCluster.cpp:886 StoreSceneCommandSuccess, :927 _CreatesSceneIfNotFound,
// :986 RecallSceneCommandSuccess, :1018 RecallSceneNotFound.
func TestCHIPStoreRecall(t *testing.T) {
	f := newFixture(t, nil)
	f.oo.SetOnOff(true)
	res, _ := f.invoke(1, sm.CommandStoreScene, &sm.StoreSceneRequest{GroupID: 0, SceneID: scene1})
	if im.Status(res.Fields.(*sm.StoreSceneResponse).Status) != im.Success || f.count(1) != 1 {
		t.Fatal("StoreScene")
	}
	if fs := f.s.state(1); !fs.valid || fs.current != scene1 {
		t.Error("current scene after StoreScene")
	}
	f.oo.SetOnOff(false)
	if _, err := f.invoke(1, sm.CommandRecallScene, &sm.RecallSceneRequest{GroupID: 0, SceneID: scene1}); err != nil || !f.oo.OnOff() {
		t.Errorf("RecallScene: %v, on %v", err, f.oo.OnOff())
	}
	if _, err := f.invoke(1, sm.CommandRecallScene, &sm.RecallSceneRequest{GroupID: 0, SceneID: 9}); !errors.Is(err, im.NotFound) {
		t.Errorf("RecallScene not found: %v", err)
	}
}

// TestScenesManagementCluster.cpp:964 StoreSceneResourceExhausted, :1174 AddSceneCommandResourceExhausted.
func TestCHIPResourceExhausted(t *testing.T) {
	f := newFixture(t, nil)
	for i := range f.s.perFabric() {
		if st := f.add(1, 0, uint8(i), "x", 0); st != im.Success {
			t.Fatalf("scene %d: %v", i, st)
		}
	}
	if st := f.add(1, 0, 100, "x", 0); st != im.ResourceExhausted {
		t.Errorf("AddScene: %v", st)
	}
	res, _ := f.invoke(1, sm.CommandStoreScene, &sm.StoreSceneRequest{GroupID: 0, SceneID: 100})
	if im.Status(res.Fields.(*sm.StoreSceneResponse).Status) != im.ResourceExhausted {
		t.Error("StoreScene")
	}
}

// TestScenesManagementCluster.cpp:1033 CopySceneCommandSuccess, :1199 _NotFound, :1350 CopySceneOverwriteExisting.
func TestCHIPCopy(t *testing.T) {
	f := newFixture(t, nil)
	f.mustAdd(1, 0, 1, "from", 70, onOffSet(1))
	f.mustAdd(1, 0, 2, "old", 0)
	res, _ := f.invoke(1, sm.CommandCopyScene, &sm.CopySceneRequest{SceneIdentifierFrom: 1, SceneIdentifierTo: 2})
	if c := res.Fields.(*sm.CopySceneResponse); im.Status(c.Status) != im.Success || c.SceneIdentifierFrom != 1 {
		t.Fatal("CopyScene")
	}
	if v := f.view(1, 0, 2); v.SceneName.Or("") != "from" || v.TransitionTime.Or(0) != 70 {
		t.Errorf("copy %+v", v)
	}
	res, _ = f.invoke(1, sm.CommandCopyScene, &sm.CopySceneRequest{SceneIdentifierFrom: 9, SceneIdentifierTo: 3})
	if im.Status(res.Fields.(*sm.CopySceneResponse).Status) != im.NotFound {
		t.Error("CopyScene not found")
	}
}

// TestScenesManagementCluster.cpp:1383 FabricScopingAddScene, :1440 FabricRemovalRemovesScenes,
// :1548 PersistenceAfterPowerCycle.
func TestCHIPFabricsAndPersistence(t *testing.T) {
	store := storage.NewMemory()
	f := newFixture(t, store)
	f.mustAdd(1, 0, 1, "fabric1", 0)
	if v := f.view(2, 0, 1); im.Status(v.Status) != im.NotFound {
		t.Error("scene visible to another fabric")
	}
	f.mustAdd(2, 0, 1, "fabric2", 0)
	g := newFixture(t, store)
	if v := g.view(1, 0, 1); v.SceneName.Or("") != "fabric1" {
		t.Errorf("not persisted: %+v", v)
	}
	g.s.RemoveFabric(1)
	if newFixture(t, store).count(1) != 0 || newFixture(t, store).count(2) != 1 {
		t.Error("fabric removal")
	}
}

// TestScenesManagementCluster.cpp:1643 TransitionTimeLimit, :1663 SceneNameLength.
func TestCHIPLimits(t *testing.T) {
	f := newFixture(t, nil)
	if st := f.add(1, 0, scene1, "TooLong", 60000001); st != im.ConstraintError {
		t.Errorf("transition: %v", st)
	}
	if st := f.add(1, 0, scene1, "12345678901234567", 100); st != im.ConstraintError {
		t.Errorf("name: %v", st)
	}
}

// The global scene serves On/Off OffWithEffect and OnWithRecallGlobalScene.
func TestGlobalScene(t *testing.T) {
	f := newFixture(t, nil)
	f.oo.SetOnOff(true)
	if err := f.s.StoreGlobalScene(1); err != nil {
		t.Fatal(err)
	}
	f.oo.SetOnOff(false)
	if err := f.s.RecallGlobalScene(1); err != nil || !f.oo.OnOff() {
		t.Errorf("%v %v", err, f.oo.OnOff())
	}
	if err := f.s.RecallGlobalScene(2); !errors.Is(err, im.NotFound) {
		t.Errorf("other fabric: %v", err)
	}
}

// TestScenesManagementCluster.cpp:1683 DuplicateFieldSets: the last set of a cluster is kept.
func TestCHIPDuplicateFieldSets(t *testing.T) {
	f := newFixture(t, nil)
	f.mustAdd(1, 0, scene1, "DuplicateEFS", 100, onOffSet(1), onOffSet(0))
	efs, _ := f.view(1, 0, scene1).ExtensionFieldSetStructs.Get()
	if len(efs) != 1 || efs[0].AttributeValueList[0].ValueUnsigned8.Or(9) != 0 {
		t.Errorf("%+v", efs)
	}
}

// A pair of the wrong type is refused at AddScene.
func TestAddSceneValueType(t *testing.T) {
	f := newFixture(t, nil)
	bad := sm.ExtensionFieldSetStruct{ClusterID: dm.ClusterID(oo.ID),
		AttributeValueList: []sm.AttributeValuePairStruct{{AttributeID: 0, ValueUnsigned16: dm.Some[uint16](1)}}}
	if st := f.add(1, 0, scene1, "x", 0, bad); st != im.InvalidCommand {
		t.Errorf("%v", st)
	}
}

// TestScenesManagementCluster.cpp:1743 RemainingCapacityUpdatesAcrossFabrics: the table is shared,
// so other fabrics' scenes lower a fabric's RemainingCapacity (CHIP FabricTableImpl
// GetRemainingCapacity: min of the fabric's and the endpoint's room); TC_S_2_6 step 5a.
func TestCHIPRemainingCapacityAcrossFabrics(t *testing.T) {
	f := newFixture(t, nil)
	f.mustAdd(1, 0, 1, "Fabric1Scene", 0)
	capacity := func() uint8 {
		t.Helper()
		r, err := et.Read(f.s, uint32(sm.AttributeFabricSceneInfo))
		if err != nil || r.Enter() != nil || r.Next() != nil {
			t.Fatal(err)
		}
		var info sm.SceneInfoStruct
		if err := info.DecodeTLV(r); err != nil {
			t.Fatal(err)
		}
		return info.RemainingCapacity
	}
	before := capacity()
	for _, fab := range []uint8{2, 3} {
		for i := range f.s.perFabric() + 5 {
			_ = f.add(fab, 0, uint8(i+2), "x", 0) // ResourceExhausted once full
		}
	}
	total := 1 + int(f.count(2)) + int(f.count(3))
	if after := capacity(); after >= before || int(after) != int(f.s.cfg.TableSize)-total || total > int(f.s.cfg.TableSize) {
		t.Errorf("RemainingCapacity %d before, %d after; %d scenes in a table of %d", before, after, total, f.s.cfg.TableSize)
	}
}
