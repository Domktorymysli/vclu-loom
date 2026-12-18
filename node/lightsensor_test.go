package node_test

// A bridged Light Sensor over the whole stack: the steps of Test_TC_ILL_2_1 and
// Test_TC_ILL_2_2 (third_party/connectedhomeip/cert-yaml) without user prompts, a
// subscriber seeing lux readings, an unreachable sensor and a restart.

import (
	"sync"
	"testing"
	"time"

	"github.com/Domktorymysli/vclu-loom/behaviors/measurement"
	"github.com/Domktorymysli/vclu-loom/bridge"
	il "github.com/Domktorymysli/vclu-loom/clusters/illuminancemeasurement"
	"github.com/Domktorymysli/vclu-loom/devices"
	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/exchange"
	"github.com/Domktorymysli/vclu-loom/message"
	"github.com/Domktorymysli/vclu-loom/storage"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

const luxUID = "CLU212345678.LUX0001"

type luxRig struct {
	*bridgeRig
	lux *devices.LightSensor
	ep  uint16
}

func newLuxRig(t *testing.T) *luxRig {
	l := &luxRig{}
	l.bridgeRig = newBridgeRig(t, func(b *bridgeRig) {
		env, err := b.br.Env(luxUID)
		if err != nil {
			t.Fatal(err)
		}
		env.Go, env.Post = inline, inline
		l.lux, err = devices.NewLightSensor(env, devices.LightSensorConfig{MinLux: 1, MaxLux: 1e5,
			Tolerance: dm.Some[uint16](300), Type: dm.Some(dm.NonNull(il.LightSensorTypePhotodiode))})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := b.br.Add(bridge.Device{UniqueID: luxUID, Name: "Terrace"}, l.lux.Endpoint); err != nil {
			t.Fatal(err)
		}
		l.ep = l.lux.ID
	})
	return l
}

func (l *luxRig) read(a il.AttributeID) tlv.Value { return l.get(l.ep, il.ID, uint32(a)) }

// Test_TC_ILL_2_1 steps 2-6: the attributes and their constraints.
func TestILL21(t *testing.T) {
	l := newLuxRig(t)
	if err := l.lux.Illuminance.ReportLux(320); err != nil {
		t.Fatal(err)
	}
	if v := l.read(il.AttributeMinMeasuredValue); v.Kind != tlv.KindUint || v.Uint < 1 || v.Uint > 65533 {
		t.Errorf("step 2 MinMeasuredValue %+v", v)
	}
	if v := l.read(il.AttributeMaxMeasuredValue); v.Kind != tlv.KindUint || v.Uint < 2 || v.Uint > 65534 {
		t.Errorf("step 3 MaxMeasuredValue %+v", v)
	}
	if v := l.read(il.AttributeMeasuredValue); v.Kind != tlv.KindUint || v.Uint != 25052 { // 10000*log10(320)+1
		t.Errorf("step 4 MeasuredValue %+v", v)
	}
	if v := l.read(il.AttributeTolerance); v.Kind != tlv.KindUint || v.Uint > 2048 {
		t.Errorf("step 5 Tolerance %+v", v)
	}
	if v := l.read(il.AttributeLightSensorType); v.Kind != tlv.KindUint || v.Uint != uint64(il.LightSensorTypePhotodiode) {
		t.Errorf("step 6 LightSensorType %+v", v)
	}
}

// Test_TC_ILL_2_2: the range (steps 2a, 2b), a covered sensor (steps 3-4: 0 is too low
// to measure, valid) and the sensor in light again (steps 5-6: at most 0xFFFE); a
// subscriber gets each reading.
func TestILL22(t *testing.T) {
	l := newLuxRig(t)
	lo, hi := l.read(il.AttributeMinMeasuredValue), l.read(il.AttributeMaxMeasuredValue)
	if lo.Uint != 1 || hi.Uint != 50001 {
		t.Fatalf("range %d..%d, want 1..50001 (1 lx..100 klx)", lo.Uint, hi.Uint)
	}
	sub := l.subscribe(0, 60, attr(l.ep, il.ID, uint32(il.AttributeMeasuredValue)))
	l.wait(5 * time.Second)
	sub.take()
	l.ctrl.Ex.Register(message.ProtocolInteractionModel, func(*exchange.Exchange) exchange.Delegate { return sub })

	_ = l.lux.Illuminance.ReportLux(0.2) // covered
	l.wait(100 * time.Millisecond)
	if v := l.read(il.AttributeMeasuredValue); v.Kind != tlv.KindUint || v.Uint != 0 {
		t.Errorf("step 4 MeasuredValue %+v", v)
	}
	_ = l.lux.Illuminance.ReportLux(2e6) // in the sun, over the sensor's maximum
	l.wait(100 * time.Millisecond)
	if v := l.read(il.AttributeMeasuredValue); v.Kind != tlv.KindUint || v.Uint != hi.Uint {
		t.Errorf("step 6 MeasuredValue %+v, want the maximum %d", v, hi.Uint)
	}
	var got []uint64
	for _, a := range attrReports(sub.take()) {
		got = append(got, value(t, a).Uint)
	}
	if len(got) != 2 || got[0] != 0 || got[1] != 50001 {
		t.Errorf("subscriber saw %v, want [0 50001]", got)
	}
}

// Readings of an unreachable sensor still read (Reachable says how much to trust them);
// after a restart the sensor keeps its endpoint and is unknown until the next reading.
func TestLightSensorUnreachableAndRestart(t *testing.T) {
	l := newLuxRig(t)
	_ = l.lux.Illuminance.ReportLux(1000)
	if err := l.br.SetReachable(luxUID, false); err != nil {
		t.Fatal(err)
	}
	if v := l.read(il.AttributeMeasuredValue); v.Uint != 30001 {
		t.Errorf("unreachable: %+v", v)
	}
	ep := l.ep
	l.devN.Close()
	_ = l.conn.Close()
	l.start()
	l.connect()
	if l.ep != ep {
		t.Fatalf("endpoint %d after restart, was %d", l.ep, ep)
	}
	if v := l.read(il.AttributeMeasuredValue); v.Kind != tlv.KindNull {
		t.Errorf("after restart: %+v, want null until a reading", v)
	}
	if v := l.read(il.AttributeMaxMeasuredValue); v.Uint != 50001 {
		t.Errorf("range after restart: %+v", v)
	}
	_ = l.lux.Illuminance.ReportLux(1000)
	if v := l.read(il.AttributeMeasuredValue); v.Uint != 30001 {
		t.Errorf("after the first reading: %+v", v)
	}
}

// ReportLux from many goroutines against a running loop: every report lands on the
// loop, the last of some goroutine wins, and nothing races (run with -race).
func TestLightSensorReportLuxConcurrent(t *testing.T) {
	n, _ := loopNode(t, storage.NewMemory(), nil)
	d, err := devices.NewLightSensor(n.Env(1), devices.LightSensorConfig{MinLux: 1, MaxLux: 1e5})
	if err != nil {
		t.Fatal(err)
	}
	if err := n.Add(d.Endpoint); err != nil {
		t.Fatal(err)
	}
	const workers, each = 8, 200
	var wg sync.WaitGroup
	for w := range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range each {
				if err := d.Illuminance.ReportLux(float64(1 + w*each + i)); err != nil {
					t.Error(err)
					return
				}
			}
		}()
	}
	wg.Wait()
	var got dm.Nullable[int32]
	done := make(chan struct{})
	_ = d.Illuminance.Env.Run(func() { got = d.Illuminance.MeasuredValue(); close(done) }) // Run keeps order: after every report
	<-done
	lasts := map[int32]bool{}
	for w := range workers {
		x, _ := measurement.LuxValue(float64(w*each + each))
		lasts[int32(x)] = true
	}
	if v, ok := got.Get(); !ok || !lasts[v] {
		t.Errorf("MeasuredValue %v, want the last reading of one goroutine %v", got, lasts)
	}
}
