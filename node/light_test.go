package node_test

// A Dimmable Light on endpoint 1 driven over the whole stack in memory (PASE,
// commissioning, CASE, Interaction Model) with a fake clock. The steps of the
// connectedhomeip certification test plans (src/app/tests/suites/certification/
// Test_TC_*.yaml, commit 3e201930, vendored in third_party/connectedhomeip/cert-yaml)
// that do not need a user prompt are transcribed; each names its file and line.

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Domktorymysli/vclu-loom/behaviors/identify"
	"github.com/Domktorymysli/vclu-loom/clock"
	desc "github.com/Domktorymysli/vclu-loom/clusters/descriptor"
	gc "github.com/Domktorymysli/vclu-loom/clusters/generalcommissioning"
	gr "github.com/Domktorymysli/vclu-loom/clusters/groups"
	idc "github.com/Domktorymysli/vclu-loom/clusters/identify"
	lc "github.com/Domktorymysli/vclu-loom/clusters/levelcontrol"
	oo "github.com/Domktorymysli/vclu-loom/clusters/onoff"
	sm "github.com/Domktorymysli/vclu-loom/clusters/scenesmanagement"
	"github.com/Domktorymysli/vclu-loom/devices"
	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/endpoint"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/internal/stacktest"
	"github.com/Domktorymysli/vclu-loom/node"
	"github.com/Domktorymysli/vclu-loom/session"
	"github.com/Domktorymysli/vclu-loom/storage"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

type lightRig struct {
	*rig
	light  *devices.DimmableLight
	cs     *session.Secure
	on     []bool
	levels []uint8
}

func newLightRig(t *testing.T) *lightRig {
	l := &lightRig{}
	l.rig = newRigWith(t, func(n *node.Node) {
		env := n.Env(1)
		env.Go = func(f func()) { f() }   // application callbacks inline: deterministic
		env.Post = func(f func()) { f() } // the test drives the node on its own goroutine
		l.light = devices.NewDimmableLight(env, devices.LightConfig{
			SetOn:    func(on bool) error { l.on = append(l.on, on); return nil },
			SetLevel: func(v uint8) error { l.levels = append(l.levels, v); return nil },
			Identify: func(bool) error { return nil },
			Effect:   func(identify.Effect) error { return nil },
		})
		if err := n.Add(l.light.Endpoint); err != nil {
			t.Fatal(err)
		}
	})
	l.commission()
	l.connect()
	var done gc.CommissioningCompleteResponse
	l.response(l.invoke(l.cs, gc.ID, uint32(gc.CommandCommissioningComplete), &gc.CommissioningCompleteRequest{}, false), &done)
	if done.ErrorCode != gc.CommissioningErrorOK {
		t.Fatalf("CommissioningComplete: %v", done.ErrorCode)
	}
	return l
}

func (l *lightRig) connect() {
	cs, err := l.caseSession()
	if err != nil {
		l.t.Fatalf("CASE: %v", err)
	}
	l.cs = cs
}

// cmd invokes a command on endpoint 1 and returns its status (SUCCESS for a response command).
func (l *lightRig) cmd(cluster, cmd uint32, fields im.Encoder) im.Status {
	l.t.Helper()
	if fields == nil {
		fields = emptyFields{}
	}
	req := im.InvokeRequest{InvokeRequests: []im.CommandData{{Path: im.Concrete(1, cluster, cmd), Fields: encode(l.t, fields)}}}
	b, err := req.Encode()
	if err != nil {
		l.t.Fatal(err)
	}
	c := l.ctrl.Request(l.cs, im.OpInvokeRequest, b)
	l.w.Net.Flush()
	if len(c.Got) == 0 {
		l.t.Fatalf("command %#x/%#x: no response", cluster, cmd)
	}
	m := c.Last()
	c.Close()
	l.w.Net.Flush()
	resp, err := im.DecodeInvokeResponse(m.Payload)
	if err != nil || len(resp.InvokeResponses) != 1 {
		l.t.Fatalf("%+v %v", resp, err)
	}
	if ib := resp.InvokeResponses[0]; ib.Status != nil {
		return ib.Status.Status.Status
	}
	return im.Success
}

type emptyFields struct{}

func (emptyFields) EncodeTLV(w *tlv.Writer, t tlv.Tag) error {
	w.StartStruct(t)
	w.End()
	return w.Err()
}

// get reads one attribute of endpoint e; the value is the decoded element.
func (l *lightRig) get(e uint16, cluster, a uint32) tlv.Value {
	l.t.Helper()
	b, _ := im.ReadRequest{AttributeRequests: []im.AttributePath{attr(e, cluster, a)}, FabricFiltered: true}.Encode()
	c := l.ctrl.Request(l.cs, im.OpReadRequest, b)
	l.w.Net.Flush()
	c.Close()
	l.w.Net.Flush()
	var reps []im.AttributeReport
	for _, rep := range c.Reports() {
		reps = append(reps, rep.AttributeReports...)
	}
	if len(reps) != 1 || reps[0].Data == nil {
		l.t.Fatalf("read %d/%#x/%#x: %+v", e, cluster, a, reps)
	}
	v, err := tlv.Decode(reps[0].Data.Data)
	if err != nil || len(v) != 1 {
		l.t.Fatal(err)
	}
	return v[0]
}

func (l *lightRig) u(cluster, a uint32) uint64 { return l.get(1, cluster, a).Uint }

func (l *lightRig) isOn() bool { return l.get(1, oo.ID, uint32(oo.AttributeOnOff)).Bool }

// set writes an unsigned value (or null) to an attribute of endpoint 1.
func (l *lightRig) set(cluster, a uint32, v dm.Nullable[uint64]) im.Status {
	l.t.Helper()
	w := tlv.NewWriter()
	if x, ok := v.Get(); ok {
		w.Uint(tlv.Anonymous(), x)
	} else {
		w.Null(tlv.Anonymous())
	}
	data, _ := w.Bytes()
	b, _ := im.WriteRequest{WriteRequests: []im.AttributeData{{Path: attr(1, cluster, a), Data: data}}}.Encode()
	c := l.ctrl.Request(l.cs, im.OpWriteRequest, b)
	l.w.Net.Flush()
	m := c.Last()
	c.Close()
	l.w.Net.Flush()
	resp, err := im.DecodeWriteResponse(m.Payload)
	if err != nil || len(resp.WriteResponses) != 1 {
		l.t.Fatalf("%+v %v", resp, err)
	}
	return resp.WriteResponses[0].Status.Status
}

// wait moves the fake clock by d, running the transitions and the network.
func (l *lightRig) wait(d time.Duration) {
	end := l.w.Clock.Now().Add(d)
	l.w.Run(d)
	if l.w.Clock.Now().Before(end) {
		l.w.Clock.Set(end)
	}
	l.w.Net.Flush()
}

func (l *lightRig) ok(step string, st im.Status) {
	l.t.Helper()
	if st != im.Success {
		l.t.Fatalf("%s: %v", step, st)
	}
}

func mtl(level uint8, tt uint16, mask, override lc.OptionsBitmap) *lc.MoveToLevelRequest {
	return &lc.MoveToLevelRequest{Level: level, TransitionTime: dm.NonNull(tt), OptionsMask: mask, OptionsOverride: override}
}

func n64(v uint64) dm.Nullable[uint64] { return dm.NonNull(v) }

// The composition chip-tool and controllers read first: Descriptor of 0 and 1 (TC_DESC_2_1 steps 1a, 1b).
func TestLightDescriptor(t *testing.T) {
	l := newLightRig(t)
	parts := l.get(0, desc.ID, uint32(desc.AttributePartsList))
	if len(parts.Children) != 1 || parts.Children[0].Uint != 1 {
		t.Errorf("endpoint 0 PartsList %+v", parts.Children)
	}
	dt := l.get(1, desc.ID, uint32(desc.AttributeDeviceTypeList))
	if len(dt.Children) != 1 || dt.Children[0].Children[0].Uint != 0x0101 || dt.Children[0].Children[1].Uint != 3 {
		t.Errorf("DeviceTypeList %+v", dt.Children)
	}
	var servers []uint64
	for _, c := range l.get(1, desc.ID, uint32(desc.AttributeServerList)).Children {
		servers = append(servers, c.Uint)
	}
	want := []uint64{uint64(idc.ID), uint64(gr.ID), uint64(oo.ID), uint64(lc.ID), uint64(desc.ID), uint64(sm.ID)}
	if len(servers) != len(want) {
		t.Fatalf("ServerList %v", servers)
	}
	for i := range want {
		if servers[i] != want[i] {
			t.Errorf("ServerList %v, want %v", servers, want)
		}
	}
	if p := l.get(1, desc.ID, uint32(desc.AttributePartsList)); len(p.Children) != 0 {
		t.Error("endpoint 1 PartsList not empty")
	}
}

// Test_TC_OO_2_1.yaml (attributes) and Test_TC_OO_2_2.yaml (commands).
func TestYAMLOnOff(t *testing.T) {
	l := newLightRig(t)
	on, onTime, wait := uint32(oo.AttributeOnOff), uint32(oo.AttributeOnTime), uint32(oo.AttributeOffWaitTime)
	if v := l.get(1, oo.ID, on); v.Kind != tlv.KindBool { // OO_2_1 L55
		t.Error("OnOff not boolean")
	}
	if v := l.get(1, oo.ID, uint32(oo.AttributeGlobalSceneControl)); v.Kind != tlv.KindBool { // L63
		t.Error("GlobalSceneControl not boolean")
	}
	initial := l.u(oo.ID, onTime)              // L71
	l.ok("L82", l.set(oo.ID, onTime, n64(30))) // L82
	if l.u(oo.ID, onTime) != 30 {              // L89
		t.Error("L89 OnTime")
	}
	l.ok("L97", l.set(oo.ID, onTime, n64(initial)))
	initial = l.u(oo.ID, wait) // L105
	l.ok("L116", l.set(oo.ID, wait, n64(30)))
	if l.u(oo.ID, wait) != 30 { // L123
		t.Error("L123 OffWaitTime")
	}
	l.ok("L131", l.set(oo.ID, wait, n64(initial)))
	if v := l.get(1, oo.ID, uint32(oo.AttributeStartUpOnOff)); v.Kind != tlv.KindNull && v.Kind != tlv.KindUint { // L139
		t.Error("L139 StartUpOnOff")
	}

	steps := []struct {
		line string
		cmd  oo.CommandID
		want bool
	}{{"OO_2_2 L50/L62", oo.CommandOff, false}, {"L69/L81", oo.CommandOn, true}, {"L88/L100", oo.CommandOn, true},
		{"L107/L119", oo.CommandOff, false}, {"L126/L138", oo.CommandOff, false}, {"L145/L157", oo.CommandToggle, true},
		{"L164/L176", oo.CommandToggle, false}}
	for _, s := range steps {
		l.ok(s.line, l.cmd(oo.ID, uint32(s.cmd), nil))
		l.wait(time.Second)
		if l.isOn() != s.want {
			t.Errorf("%s: OnOff %v", s.line, !s.want)
		}
	}
}

// Test_TC_LVL_2_1.yaml: attribute ranges with the Lighting feature.
func TestYAMLLevelAttributes(t *testing.T) {
	l := newLightRig(t)
	if v := l.u(lc.ID, uint32(lc.AttributeCurrentLevel)); v > 254 { // L52
		t.Error("L52")
	}
	if l.u(lc.ID, uint32(lc.AttributeMinLevel)) != 1 || l.u(lc.ID, uint32(lc.AttributeMaxLevel)) != 254 { // L73, L96
		t.Error("L73/L96 MinLevel 1, MaxLevel 254")
	}
	if v := l.u(lc.ID, uint32(lc.AttributeCurrentLevel)); v < 1 || v > 254 { // L118
		t.Error("L118 CurrentLevel within MinLevel..MaxLevel")
	}
	_ = l.get(1, lc.ID, uint32(lc.AttributeRemainingTime))                                                         // L63
	_ = l.get(1, lc.ID, uint32(lc.AttributeOnOffTransitionTime))                                                   // L180
	if v := l.get(1, lc.ID, uint32(lc.AttributeOnLevel)); v.Kind != tlv.KindNull && (v.Uint < 1 || v.Uint > 254) { // L190
		t.Error("L190 OnLevel")
	}
	_ = l.get(1, lc.ID, uint32(lc.AttributeOptions))             // L250
	_ = l.get(1, lc.ID, uint32(lc.AttributeStartUpCurrentLevel)) // L258
}

// preconditions of LVL_3_1 to LVL_6_1: On, OnOffTransitionTime 0, Options 0.
func (l *lightRig) levelPreconditions() {
	l.ok("On", l.cmd(oo.ID, uint32(oo.CommandOn), nil))
	if !l.isOn() {
		l.t.Fatal("not on")
	}
	l.ok("OnOffTransitionTime", l.set(lc.ID, uint32(lc.AttributeOnOffTransitionTime), n64(0)))
	l.ok("Options", l.set(lc.ID, uint32(lc.AttributeOptions), n64(0)))
}

func (l *lightRig) level() uint64 { return l.u(lc.ID, uint32(lc.AttributeCurrentLevel)) }

func (l *lightRig) levelIn(step string, lo, hi uint64) {
	l.t.Helper()
	if v := l.level(); v < lo || v > hi {
		l.t.Errorf("%s: CurrentLevel %d, want %d..%d", step, v, lo, hi)
	}
}

// Test_TC_LVL_3_1.yaml: MoveToLevel, MoveToLevelWithOnOff and Options/ExecuteIfOff.
func TestYAMLLevelMoveToLevel(t *testing.T) {
	l := newLightRig(t)
	l.levelPreconditions()
	lvl := uint32(lc.CommandMoveToLevel)
	l.ok("L72", l.set(lc.ID, uint32(lc.AttributeOnLevel), dm.Null[uint64]()))
	l.ok("L79", l.cmd(oo.ID, uint32(oo.CommandOff), nil))
	l.ok("L85", l.cmd(lc.ID, uint32(lc.CommandMoveToLevelWithOnOff), mtl(50, 0, 0, 0)))
	if !l.isOn() || l.level() != 50 { // L100, L108
		t.Fatalf("L100/L108: on %v level %d", l.isOn(), l.level())
	}
	l.ok("L115", l.cmd(oo.ID, uint32(oo.CommandOn), nil))
	l.ok("L121", l.cmd(lc.ID, lvl, mtl(50, 0, 0, 0)))
	l.levelIn("L136", 50, 50)
	l.ok("L144", l.cmd(lc.ID, lvl, mtl(200, 300, 0, 0)))
	l.wait(10 * time.Second)
	l.levelIn("L169", 85, 115)
	l.wait(10 * time.Second)
	l.levelIn("L187", 127, 173)
	l.wait(10 * time.Second)
	l.levelIn("L206", 170, 200)
	l.wait(5 * time.Second)
	l.levelIn("L225", 200, 200)
	for _, opts := range []struct {
		line         string
		options      uint64
		at120, at140 uint64
	}{{"step 5", 0, 100, 100}, {"step 6", 1, 120, 120}} {
		l.ok(opts.line, l.set(lc.ID, uint32(lc.AttributeOptions), n64(opts.options)))
		if l.u(lc.ID, uint32(lc.AttributeOptions)) != opts.options {
			t.Fatalf("%s: Options", opts.line)
		}
		l.ok(opts.line, l.cmd(oo.ID, uint32(oo.CommandOn), nil))
		l.ok(opts.line, l.cmd(lc.ID, lvl, mtl(100, 0, 0, 0)))
		l.levelIn(opts.line+"e", 100, 100)
		l.ok(opts.line, l.cmd(oo.ID, uint32(oo.CommandOff), nil))
		l.ok(opts.line, l.cmd(lc.ID, lvl, mtl(120, 0, 0, 0)))
		l.levelIn(opts.line+"h", opts.at120, opts.at120)
		l.ok(opts.line, l.cmd(lc.ID, lvl, mtl(140, 0, 1, 0)))
		l.levelIn(opts.line+"j", opts.at140, opts.at140)
		l.ok(opts.line, l.cmd(lc.ID, lvl, mtl(160, 0, 1, 1)))
		l.levelIn(opts.line+"l", 160, 160)
	}
}

// Test_TC_LVL_4_1.yaml: Move and MoveWithOnOff.
func TestYAMLLevelMove(t *testing.T) {
	l := newLightRig(t)
	l.levelPreconditions()
	l.ok("L81", l.cmd(oo.ID, uint32(oo.CommandOff), nil))
	l.ok("L87", l.cmd(lc.ID, uint32(lc.CommandMoveWithOnOff), &lc.MoveRequest{MoveMode: lc.MoveModeUp, Rate: dm.NonNull[uint8](10)}))
	if !l.isOn() { // L102
		t.Fatal("L102 not on")
	}
	l.wait(5 * time.Second)
	l.levelIn("L127", 0, 254)
	l.ok("L136", l.cmd(oo.ID, uint32(oo.CommandOn), nil))
	l.ok("L142", l.cmd(lc.ID, uint32(lc.CommandMoveToLevel), mtl(50, 0, 0, 0)))
	l.levelIn("L157", 50, 50)
	l.ok("L165", l.cmd(lc.ID, uint32(lc.CommandMove), &lc.MoveRequest{MoveMode: lc.MoveModeUp, Rate: dm.NonNull[uint8](5)}))
	l.wait(10 * time.Second)
	l.levelIn("L189", 85, 115)
	l.wait(10 * time.Second)
	l.levelIn("L207", 127, 173)
	l.wait(10 * time.Second)
	l.levelIn("L226", 170, 230)
	l.wait(19 * time.Second)
	l.levelIn("L245", 254, 254)
	min := l.u(lc.ID, uint32(lc.AttributeMinLevel)) // L253
	if min != 1 {
		t.Errorf("L253 MinLevel %d", min)
	}
	l.ok("L263", l.cmd(lc.ID, uint32(lc.CommandMoveToLevel), mtl(uint8(min), 0, 0, 0)))
	if st := l.cmd(lc.ID, uint32(lc.CommandMove), &lc.MoveRequest{MoveMode: lc.MoveModeUp, Rate: dm.NonNull[uint8](0), OptionsMask: 1, OptionsOverride: 1}); st != im.InvalidCommand {
		t.Errorf("L278 rate 0: %v", st)
	}
	l.wait(5 * time.Second)
	l.levelIn("L304", min, min)
	l.ok("L312", l.cmd(oo.ID, uint32(oo.CommandOff), nil))
	if l.isOn() { // L317
		t.Error("L317")
	}
}

// Test_TC_LVL_5_1.yaml: Step and StepWithOnOff.
func TestYAMLLevelStep(t *testing.T) {
	l := newLightRig(t)
	l.levelPreconditions()
	l.ok("L71", l.cmd(oo.ID, uint32(oo.CommandOff), nil))
	l.ok("L77", l.cmd(lc.ID, uint32(lc.CommandStepWithOnOff), &lc.StepRequest{StepMode: lc.StepModeUp, StepSize: 50, TransitionTime: dm.NonNull[uint16](0)}))
	if !l.isOn() { // L94
		t.Fatal("L94 not on")
	}
	l.ok("L102", l.cmd(oo.ID, uint32(oo.CommandOn), nil))
	l.ok("L108", l.cmd(lc.ID, uint32(lc.CommandMoveToLevel), mtl(50, 0, 0, 0)))
	l.levelIn("L123", 50, 50)
	l.ok("L131", l.cmd(lc.ID, uint32(lc.CommandStep), &lc.StepRequest{StepMode: lc.StepModeUp, StepSize: 150, TransitionTime: dm.NonNull[uint16](300)}))
	l.wait(10 * time.Second)
	l.levelIn("L158", 85, 115)
	l.wait(10 * time.Second)
	l.levelIn("L176", 127, 173)
	l.wait(10 * time.Second)
	l.levelIn("L195", 170, 200)
	l.wait(5 * time.Second)
	l.levelIn("L214", 200, 200)
}

// Test_TC_LVL_6_1.yaml: Stop and StopWithOnOff.
func TestYAMLLevelStop(t *testing.T) {
	l := newLightRig(t)
	l.levelPreconditions()
	l.ok("L65", l.cmd(lc.ID, uint32(lc.CommandMoveToLevel), mtl(50, 0, 0, 0)))
	l.levelIn("L80", 50, 50)
	move := &lc.MoveRequest{MoveMode: lc.MoveModeUp, Rate: dm.NonNull[uint8](5)}
	l.ok("L88", l.cmd(lc.ID, uint32(lc.CommandMove), move))
	l.wait(5 * time.Second)
	l.ok("L111", l.cmd(lc.ID, uint32(lc.CommandStop), &lc.StopRequest{}))
	l.levelIn("L132", 64, 86)
	l.ok("L142", l.cmd(lc.ID, uint32(lc.CommandMove), move))
	l.wait(5 * time.Second)
	l.ok("L166", l.cmd(lc.ID, uint32(lc.CommandStopWithOnOff), &lc.StopRequest{}))
	l.levelIn("L187", 85, 115)
}

// Test_TC_I_2_2.yaml: Identify command, countdown and write.
func TestYAMLIdentify(t *testing.T) {
	l := newLightRig(t)
	it := uint32(idc.AttributeIdentifyTime)
	if v := l.u(idc.ID, uint32(idc.AttributeIdentifyType)); v > 5 { // L43
		t.Error("L43")
	}
	l.ok("L55", l.cmd(idc.ID, uint32(idc.CommandIdentify), &idc.IdentifyRequest{IdentifyTime: 60}))
	if v := l.u(idc.ID, it); v < 51 || v > 60 { // L80
		t.Errorf("L80: %d", v)
	}
	l.wait(10 * time.Second)
	if v := l.u(idc.ID, it); v < 42 || v > 58 { // L98
		t.Errorf("L98: %d", v)
	}
	l.ok("L109", l.cmd(idc.ID, uint32(idc.CommandIdentify), &idc.IdentifyRequest{IdentifyTime: 0}))
	if l.u(idc.ID, it) != 0 { // L118
		t.Error("L118")
	}
	l.ok("L126", l.set(idc.ID, it, n64(15)))
	l.wait(15 * time.Second)
	if v := l.u(idc.ID, it); v > 5 { // L159
		t.Errorf("L159: %d", v)
	}
}

// Test_TC_G_2_1.yaml: NameSupport is 0x80 with GroupNames and not writable.
func TestYAMLGroups(t *testing.T) {
	l := newLightRig(t)
	if l.u(gr.ID, uint32(gr.AttributeNameSupport)) != 0x80 { // L47 Step 1a
		t.Error("Step 1a NameSupport")
	}
	if st := l.set(gr.ID, uint32(gr.AttributeNameSupport), n64(0)); st != im.UnsupportedWrite { // L64 Step 2a
		t.Errorf("Step 2a: %v", st)
	}
}

// The M2 contract in memory: toggle, move-to-level 128 over 1 s, read back,
// restart from the same store, read back (as contract/m2-light).
func TestLightPersistsAcrossRestart(t *testing.T) {
	l := newLightRig(t)
	l.ok("toggle", l.cmd(oo.ID, uint32(oo.CommandToggle), nil))
	l.ok("move-to-level", l.cmd(lc.ID, uint32(lc.CommandMoveToLevel), mtl(128, 10, 0, 0)))
	l.wait(2 * time.Second)
	if !l.isOn() || l.level() != 128 {
		t.Fatalf("before restart: on %v level %d", l.isOn(), l.level())
	}
	if n := len(l.on); n == 0 || !l.on[n-1] || l.levels[len(l.levels)-1] != 128 {
		t.Errorf("outputs on %v level %v", l.on, l.levels)
	}
	l.devN.Close()
	_ = l.conn.Close()
	l.on, l.levels = nil, nil
	l.start()
	l.connect()
	if !l.isOn() || l.level() != 128 {
		t.Errorf("after restart: on %v level %d", l.isOn(), l.level())
	}
	if len(l.on) != 1 || !l.on[0] || len(l.levels) != 1 || l.levels[0] != 128 {
		t.Errorf("outputs at start: on %v level %v", l.on, l.levels)
	}
	_ = stacktest.Passcode
}

type recAdvertiser struct {
	node.NopAdvertiser
	last node.Commissionable
}

func (a *recAdvertiser) Commissionable(c node.Commissionable) error { a.last = c; return nil }

// The commissionable record's DT key names the light once endpoint 1 is added (4.3.1.5).
func TestLightCommissionableDeviceType(t *testing.T) {
	adv := &recAdvertiser{}
	newRigWith(t, func(n *node.Node) {
		_ = n.Add(devices.NewDimmableLight(n.Env(1), devices.LightConfig{}).Endpoint)
	}, func(c *node.Config) { c.Advertiser = adv })
	if adv.last.DeviceType != 0x0101 || adv.last.Discriminator != 3840 {
		t.Errorf("%+v", adv.last)
	}
}

// Remove stops the light, deletes its stored state and reports PartsList; the same
// ID added again starts from defaults. Close stops application timers.
func TestLightRemove(t *testing.T) {
	var changes []endpoint.Change
	var light *devices.DimmableLight
	r := newRigWith(t, func(n *node.Node) {
		light = devices.NewDimmableLight(n.Env(1), devices.LightConfig{Level: 50})
		if err := n.Add(light.Endpoint); err != nil {
			t.Fatal(err)
		}
	}, func(c *node.Config) {
		c.OnAttributeChanged = func(ch endpoint.Change) { changes = append(changes, ch) }
	})
	_ = light.Level.MoveToLevel(200, dm.NonNull[uint16](0), lc.OptionsExecuteIfOff, lc.OptionsExecuteIfOff)
	_ = light.Level.MoveToLevel(10, dm.NonNull[uint16](100), lc.OptionsExecuteIfOff, lc.OptionsExecuteIfOff)
	changes = nil
	if err := r.devN.Remove(1); err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(changes, func(c endpoint.Change) bool {
		return c.Endpoint == 0 && c.Cluster == desc.ID && c.Attribute == uint32(desc.AttributePartsList) && !c.Quiet
	}) {
		t.Errorf("no PartsList change: %+v", changes)
	}
	r.w.Clock.Advance(time.Minute)
	if v, _ := light.Level.CurrentLevel().Get(); v != 200 || light.Level.TransitionActive() {
		t.Errorf("fade ran after Remove: %d", v)
	}
	keys, _ := r.store.Keys()
	for _, k := range keys {
		if strings.HasPrefix(k, "attr.1.") || strings.HasPrefix(k, "scenes.1.") {
			t.Errorf("key %s left", k)
		}
	}
	if slices.Contains(r.devN.Endpoints(), 1) {
		t.Error("endpoint 1 still listed")
	}
	again := devices.NewDimmableLight(r.devN.Env(1), devices.LightConfig{Level: 50})
	if err := r.devN.Add(again.Endpoint); err != nil {
		t.Fatal(err)
	}
	if v, _ := again.Level.CurrentLevel().Get(); v != 50 {
		t.Errorf("reused ID inherited level %d", v)
	}
	_ = again.Level.MoveToLevel(200, dm.NonNull[uint16](100), lc.OptionsExecuteIfOff, lc.OptionsExecuteIfOff)
	r.devN.Close()
	r.w.Clock.Advance(time.Minute)
	if v, _ := again.Level.CurrentLevel().Get(); v != 50 || again.Level.TransitionActive() {
		t.Errorf("fade ran after Close: %d", v)
	}
}

// Add and Remove from outside the loop post to it and wait; run with -race.
func TestLightAddFromOtherGoroutine(t *testing.T) {
	loop := make(chan func(), 16)
	done := make(chan struct{})
	go func() {
		for f := range loop {
			f()
		}
		close(done)
	}()
	cfg := node.Config{Store: storage.NewMemory(), Clock: clock.NewFake(time.Unix(0, 0)), Post: func(f func()) { loop <- f },
		Info: info(), Passcode: stacktest.Passcode, Discriminator: 3840, Salt: stacktest.Salt}
	n, err := node.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	env := n.Env(1)
	env.Go = func(f func()) { f() } // the hand-off to the loop before the check below
	l := devices.NewDimmableLight(env, devices.LightConfig{})
	if err := n.Add(l.Endpoint); err != nil {
		t.Fatal(err)
	}
	if err := l.OnOff.Report(true); err != nil {
		t.Fatal(err)
	}
	got := make(chan bool)
	loop <- func() { got <- l.OnOff.OnOff() }
	if !<-got {
		t.Error("Report not applied on the loop")
	}
	if err := n.Remove(1); err != nil {
		t.Fatal(err)
	}
	if err := l.OnOff.Report(false); err == nil {
		t.Error("Report accepted after Remove")
	}
	close(loop)
	<-done
}
