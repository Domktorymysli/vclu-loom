package main

import (
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/Domktorymysli/vclu-loom/clock"
	tc "github.com/Domktorymysli/vclu-loom/clusters/thermostat"
	"github.com/Domktorymysli/vclu-loom/devices"
	"github.com/Domktorymysli/vclu-loom/node"
	"github.com/Domktorymysli/vclu-loom/storage"
)

// SIGUSR2 and the app pipe change the set from different goroutines; the plug map must
// agree with the bridge afterwards (and -race sees no race on it).
func TestBridgeSetChangesConcurrently(t *testing.T) {
	loop := make(chan func(), 64)
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		for {
			select {
			case f := <-loop:
				f()
			case <-stop:
				return
			}
		}
	}()
	n, err := node.New(node.Config{Store: storage.NewMemory(), Clock: clock.Real(), Post: func(f func()) { loop <- f },
		Passcode: 20202021, Discriminator: 3840, BuildTime: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)})
	if err != nil {
		t.Fatal(err)
	}
	d, err := newDUTBridge(n, func(string, ...any) {}, lightOpts{})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Add(2)
		go func() { defer wg.Done(); d.toggleExtra() }()
		go func() {
			defer wg.Done()
			name := "AddPlug"
			if i%2 == 1 {
				name = "Remove"
			}
			_ = d.run(pipeCommand{Name: name, UniqueID: "x", Label: "X"})
		}()
	}
	wg.Wait()
	var plugs []string
	for uid := range d.plugs {
		plugs = append(plugs, uid)
	}
	slices.Sort(plugs)
	var exposed []string
	for _, uid := range d.br.Devices() {
		if slices.Contains([]string{"plug-1", "light-1", "extra", "x"}, uid) {
			exposed = append(exposed, uid)
		}
	}
	if !slices.Equal(plugs, exposed) {
		t.Errorf("plug map %v, bridge %v", plugs, exposed)
	}
}

// The fan is on the bridge and the app pipe's SetFanPercent reports its knob.
func TestBridgeFan(t *testing.T) {
	loop := make(chan func(), 64)
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		for {
			select {
			case f := <-loop:
				f()
			case <-stop:
				return
			}
		}
	}()
	n, err := node.New(node.Config{Store: storage.NewMemory(), Clock: clock.Real(), Post: func(f func()) { loop <- f },
		Passcode: 20202021, Discriminator: 3840, BuildTime: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)})
	if err != nil {
		t.Fatal(err)
	}
	d, err := newDUTBridge(n, func(string, ...any) {}, lightOpts{})
	if err != nil {
		t.Fatal(err)
	}
	if !d.fan.HasDeviceType(devices.TypeFan.ID) || !slices.Contains(d.br.Devices(), "fan-1") {
		t.Fatal("no fan on the bridge")
	}
	if !d.color.HasDeviceType(devices.TypeExtendedColorLight.ID) || d.fan.ID != 12 || d.color.ID != 13 {
		t.Fatalf("color light: fan on %d, color on %d", d.fan.ID, d.color.ID)
	}
	v := int32(101)
	if err := d.run(pipeCommand{Name: "SetFanPercent", Value: &v}); err == nil {
		t.Error("101 % accepted")
	}
	v = 70
	if err := d.run(pipeCommand{Name: "SetFanPercent", Value: &v}); err != nil {
		t.Fatal(err)
	}
	got := make(chan uint8)
	for range 100000 { // Report runs on the loop after the hand-off
		loop <- func() { got <- d.fan.FanControl.PercentCurrent() }
		if <-got == 70 {
			return
		}
	}
	t.Fatal("PercentCurrent never 70")
}

// The air conditioner is on the bridge with cooling and Auto.
func TestBridgeAirConditioner(t *testing.T) {
	loop := make(chan func(), 64)
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		for {
			select {
			case f := <-loop:
				f()
			case <-stop:
				return
			}
		}
	}()
	n, err := node.New(node.Config{Store: storage.NewMemory(), Clock: clock.Real(), Post: func(f func()) { loop <- f },
		Passcode: 20202021, Discriminator: 3840, BuildTime: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)})
	if err != nil {
		t.Fatal(err)
	}
	d, err := newDUTBridge(n, func(string, ...any) {}, lightOpts{})
	if err != nil {
		t.Fatal(err)
	}
	f := d.ac.Thermostat.Info().FeatureMap
	if !slices.Contains(d.br.Devices(), "ac-1") || f != uint32(tc.FeatureHeating|tc.FeatureCooling|tc.FeatureAutoMode) {
		t.Fatalf("ac-1: devices %v, features %#x", d.br.Devices(), f)
	}
	if d.ac.ID != d.color.ID+1 {
		t.Errorf("ac-1 on endpoint %d, the color light on %d", d.ac.ID, d.color.ID)
	}
}

// The light sensor is on the bridge with a first reading, and the app pipe's
// SetMeasuredValue for lux-1 reports a raw MeasuredValue.
func TestBridgeLightSensor(t *testing.T) {
	loop := make(chan func(), 64)
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		for {
			select {
			case f := <-loop:
				f()
			case <-stop:
				return
			}
		}
	}()
	n, err := node.New(node.Config{Store: storage.NewMemory(), Clock: clock.Real(), Post: func(f func()) { loop <- f },
		Passcode: 20202021, Discriminator: 3840, BuildTime: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)})
	if err != nil {
		t.Fatal(err)
	}
	d, err := newDUTBridge(n, func(string, ...any) {}, lightOpts{})
	if err != nil {
		t.Fatal(err)
	}
	if !d.lux.HasDeviceType(devices.TypeLightSensor.ID) || !slices.Contains(d.br.Devices(), "lux-1") {
		t.Fatal("no light sensor on the bridge")
	}
	for _, bad := range []int32{-1, 50002, 0xFFFE, 0xFFFF} { // above MaxMeasuredValue 50001: an error, not a silent drop
		if err := d.run(pipeCommand{Name: "SetMeasuredValue", UniqueID: "lux-1", Value: &bad}); err == nil {
			t.Errorf("%d accepted", bad)
		}
	}
	v := int32(40001)
	if err := d.run(pipeCommand{Name: "SetMeasuredValue", UniqueID: "lux-1", Value: &v}); err != nil {
		t.Fatal(err)
	}
	got := make(chan int32)
	for range 100000 { // Report runs on the loop after the hand-off
		loop <- func() { x, _ := d.lux.Illuminance.MeasuredValue().Get(); got <- x }
		if <-got == 40001 {
			return
		}
	}
	t.Fatal("MeasuredValue never 40001")
}
