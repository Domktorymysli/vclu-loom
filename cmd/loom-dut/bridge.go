package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/Domktorymysli/vclu-loom/behaviors/colorcontrol"
	"github.com/Domktorymysli/vclu-loom/behaviors/fancontrol"
	"github.com/Domktorymysli/vclu-loom/behaviors/measurement"
	"github.com/Domktorymysli/vclu-loom/behaviors/windowcovering"
	"github.com/Domktorymysli/vclu-loom/bridge"
	fc "github.com/Domktorymysli/vclu-loom/clusters/fancontrol"
	il "github.com/Domktorymysli/vclu-loom/clusters/illuminancemeasurement"
	tc "github.com/Domktorymysli/vclu-loom/clusters/thermostat"
	"github.com/Domktorymysli/vclu-loom/devices"
	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/endpoint"
	"github.com/Domktorymysli/vclu-loom/node"
)

// The light sensor's range: 1 lx to 100 klx (MeasuredValue 1 to 50001).
const luxMin, luxMax = 1, 1e5

// dutBridge is -bridge: an Aggregator with one device of each kind vclu exposes.
// On a fresh store they get endpoints 2 (plug) to 9 (button), 10 (a window covering with a
// simulated motor), 11 (a thermostat), 12 (a fan), 13 (an Extended Color Light), 14 (an
// air conditioner: a thermostat with cooling and Auto) and 15 (a light sensor); "extra" (a
// plug) comes and goes with SIGUSR2 or the app pipe.
type dutBridge struct {
	n      *node.Node
	br     *bridge.Bridge
	logf   func(string, ...any)
	plugs  map[string]*devices.OnOff
	meas   map[string]*devices.Measurement
	cont   *devices.ContactSensor
	occ    *devices.OccupancySensor
	btn    *devices.GenericSwitch
	cover  *coverMotor
	thermo *devices.Thermostat
	fan    *devices.Fan
	color  *devices.ColorLight
	ac     *devices.Thermostat
	lux    *devices.LightSensor
	lo     lightOpts // -delay and -fail-onoff for the plugs and lights
	// ops serializes what changes the set (signals, app pipe): plugs and the bridge's set
	// are read and changed by more than one goroutine.
	ops sync.Mutex
}

func newDUTBridge(n *node.Node, logf func(string, ...any), lo lightOpts) (*dutBridge, error) {
	br, err := bridge.New(n, bridge.Config{OnRename: func(uid, l string) { logf("bridge: %s renamed %q by a controller", uid, l) }})
	if err != nil {
		return nil, err
	}
	d := &dutBridge{n: n, br: br, logf: logf, lo: lo, plugs: map[string]*devices.OnOff{}, meas: map[string]*devices.Measurement{}}
	steps := []func() error{
		func() error { return d.addPlug("plug-1", "Plug") },
		func() error { return d.addOnOffLight("light-1", "Light") },
		func() error {
			return d.add("dimmer-1", "Dimmer", func(env *endpoint.Env) (*endpoint.Endpoint, error) {
				l := devices.NewDimmableLight(env, devices.LightConfig{
					SetOn:    func(on bool) error { return lo.output(logf, "dimmer-1: on", on, lo.failOnOff) },
					SetLevel: func(v uint8) error { return lo.output(logf, "dimmer-1: level", v, lo.failLevel) }})
				return l.Endpoint, nil
			})
		},
		func() error {
			return d.addMeasurement("temp-1", "Temperature", devices.NewTemperatureSensor, 2150, -4000, 8500)
		},
		func() error { return d.addMeasurement("hum-1", "Humidity", devices.NewHumiditySensor, 4500, 0, 10000) },
		func() error {
			return d.add("contact-1", "Window", func(env *endpoint.Env) (*endpoint.Endpoint, error) {
				d.cont = devices.NewContactSensor(env, devices.SensorConfig{})
				return d.cont.Endpoint, nil
			})
		},
		func() error {
			return d.add("occupancy-1", "Motion", func(env *endpoint.Env) (*endpoint.Endpoint, error) {
				d.occ = devices.NewOccupancySensor(env, devices.SensorConfig{})
				return d.occ.Endpoint, nil
			})
		},
		func() error {
			return d.add("button-1", "Button", func(env *endpoint.Env) (*endpoint.Endpoint, error) {
				var err error
				d.btn, err = devices.NewGenericSwitch(env, devices.SensorConfig{})
				if err != nil {
					return nil, err
				}
				return d.btn.Endpoint, nil
			})
		},
		func() error {
			m := &coverMotor{logf: logf}
			var start [2]uint16 // copied before Add: afterwards the motor's state is m.mu's
			err := d.add("cover-1", "Shutter", func(env *endpoint.Env) (*endpoint.Endpoint, error) {
				c, err := devices.NewWindowCovering(env, devices.WindowCoveringConfig{Tilt: true,
					GoToLift: func(p uint16) error { return m.goTo(0, p) },
					GoToTilt: func(p uint16) error { return m.goTo(1, p) },
					Stop:     m.stop})
				if err != nil {
					return nil, err
				}
				m.cover = c.Covering
				lift, _ := c.Covering.CurrentLift().Get() // the stored position: where the motor stopped
				tilt, _ := c.Covering.CurrentTilt().Get()
				m.pos, start = [2]uint16{lift, tilt}, [2]uint16{lift, tilt}
				return c.Endpoint, nil
			})
			if err != nil {
				return err
			}
			d.cover = m
			_ = m.cover.ReportLift(start[0]) // the real state right after Add
			_ = m.cover.ReportTilt(start[1])
			return m.cover.ReportMotion(windowcovering.Stopped, windowcovering.Stopped)
		},
		func() error {
			return d.add("thermostat-1", "Thermostat", func(env *endpoint.Env) (*endpoint.Endpoint, error) {
				var err error
				d.thermo, err = devices.NewThermostat(env, devices.ThermostatConfig{RunningState: true,
					SetHeatingSetpoint: func(v int16) error { return lo.output(logf, "thermostat-1: setpoint", v, false) },
					SetSystemMode:      func(m tc.SystemModeEnum) error { return lo.output(logf, "thermostat-1: mode", m, false) }})
				if err != nil {
					return nil, err
				}
				th := d.thermo.Thermostat
				go func() { _ = th.ReportLocalTemperature(2150) }() // a first reading once the loop runs
				return d.thermo.Endpoint, nil
			})
		},
		func() error {
			return d.add("fan-1", "Fan", func(env *endpoint.Env) (*endpoint.Endpoint, error) {
				d.fan = devices.NewFan(env, devices.FanConfig{Sequence: fc.FanModeSequenceOffLowMedHighAuto, SpeedMax: 10, Step: true,
					SetFan: func(v fancontrol.Setting) error { return lo.output(logf, "fan-1: setting", v, false) }})
				_ = d.fan.FanControl.Report(0) // the fan is off at start (Run keeps the order of Reports)
				return d.fan.Endpoint, nil
			})
		},
		func() error {
			return d.add("color-1", "Color light", func(env *endpoint.Env) (*endpoint.Endpoint, error) {
				d.color = devices.NewExtendedColorLight(env, devices.ColorLightConfig{
					SetOn:    func(on bool) error { return lo.output(logf, "color-1: on", on, lo.failOnOff) },
					SetLevel: func(v uint8) error { return lo.output(logf, "color-1: level", v, lo.failLevel) },
					SetColor: func(c colorcontrol.Color) error {
						r, g, b, w := c.RGBW()
						return lo.output(logf, "color-1: rgbw", [4]uint8{r, g, b, w}, false)
					}})
				return d.color.Endpoint, nil
			})
		},
		func() error {
			return d.add("ac-1", "Air conditioner", func(env *endpoint.Env) (*endpoint.Endpoint, error) {
				var err error
				d.ac, err = devices.NewThermostat(env, devices.ThermostatConfig{Auto: true, FanOnly: true, Dry: true, RunningState: true,
					SetHeatingSetpoint: func(v int16) error { return lo.output(logf, "ac-1: heating setpoint", v, false) },
					SetCoolingSetpoint: func(v int16) error { return lo.output(logf, "ac-1: cooling setpoint", v, false) },
					SetSystemMode:      func(m tc.SystemModeEnum) error { return lo.output(logf, "ac-1: mode", m, false) }})
				if err != nil {
					return nil, err
				}
				th := d.ac.Thermostat
				go func() { _ = th.ReportLocalTemperature(2450) }()
				return d.ac.Endpoint, nil
			})
		},
		func() error {
			return d.add("lux-1", "Light sensor", func(env *endpoint.Env) (*endpoint.Endpoint, error) {
				var err error
				d.lux, err = devices.NewLightSensor(env, devices.LightSensorConfig{MinLux: luxMin, MaxLux: luxMax,
					Type: dm.Some(dm.NonNull(il.LightSensorTypePhotodiode))})
				if err != nil {
					return nil, err
				}
				_ = d.lux.Illuminance.ReportLux(320) // a first reading
				return d.lux.Endpoint, nil
			})
		},
	}
	for _, s := range steps {
		if err := s(); err != nil {
			return nil, err
		}
	}
	gone, err := br.Prune()
	if len(gone) > 0 {
		logf("bridge: pruned %v", gone)
	}
	return d, err
}

func (d *dutBridge) add(uid, name string, build func(*endpoint.Env) (*endpoint.Endpoint, error)) error {
	env, err := d.br.Env(uid)
	if err != nil {
		return err
	}
	e, err := build(env)
	if err != nil {
		return err
	}
	if _, err := d.br.Add(bridge.Device{UniqueID: uid, Name: name, VendorName: "vclu-loom", ProductName: "loom-dut " + uid}, e); err != nil {
		return err
	}
	d.logf("bridge: %s %q on endpoint %d", uid, name, e.ID)
	return nil
}

func (d *dutBridge) addPlug(uid, name string) error {
	return d.add(uid, name, func(env *endpoint.Env) (*endpoint.Endpoint, error) {
		p := devices.NewOnOffPlugInUnit(env, devices.OnOffConfig{SetOn: func(on bool) error { return d.lo.output(d.logf, uid+": on", on, d.lo.failOnOff) }})
		d.plugs[uid] = p
		return p.Endpoint, nil
	})
}

func (d *dutBridge) addOnOffLight(uid, name string) error {
	return d.add(uid, name, func(env *endpoint.Env) (*endpoint.Endpoint, error) {
		l := devices.NewOnOffLight(env, devices.OnOffConfig{SetOn: func(on bool) error { return d.lo.output(d.logf, uid+": on", on, d.lo.failOnOff) }})
		d.plugs[uid] = l
		return l.Endpoint, nil
	})
}

// addMeasurement adds a sensor with its range (Test_TC_RH_2_1 computes with MinMeasuredValue, so not null).
func (d *dutBridge) addMeasurement(uid, name string, build func(*endpoint.Env, devices.SensorConfig) (*devices.Measurement, error), v, lo, hi int32) error {
	return d.add(uid, name, func(env *endpoint.Env) (*endpoint.Endpoint, error) {
		m, err := build(env, devices.SensorConfig{Min: dm.NonNull(lo), Max: dm.NonNull(hi)})
		if err != nil {
			return nil, err
		}
		d.meas[uid] = m
		go func() { _ = m.Measurement.Report(v) }() // a first reading once the loop runs
		return m.Endpoint, nil
	})
}

// toggleExtra adds the "extra" plug, or removes it when present (SIGUSR2).
func (d *dutBridge) toggleExtra() {
	d.ops.Lock()
	defer d.ops.Unlock()
	if _, ok := d.plugs["extra"]; ok {
		delete(d.plugs, "extra")
		d.logf("bridge: remove extra: %v", d.br.Remove("extra"))
		return
	}
	d.logf("bridge: add extra: %v", d.addPlug("extra", "Extra plug"))
}

// wall reports plug-1 toggled at the wall (SIGUSR1).
func (d *dutBridge) wall() {
	d.ops.Lock()
	p := d.plugs["plug-1"]
	d.ops.Unlock()
	on := !p.OnOff.OnOff()
	d.logf("wall switch: plug-1 report on=%v (%v)", on, p.OnOff.Report(on))
}

// pipeCommand is a line of the app pipe: the JSON of connectedhomeip's named pipe
// commands (examples/platform/linux/NamedPipeCommands, AllClustersCommandDelegate) that the
// python certification tests write with --app-pipe, plus a few of our own.
type pipeCommand struct {
	Name                         string
	EndpointID                   uint16 `json:"EndpointId"`
	Occupancy                    *int
	NewState                     *bool
	MultiPressNumPresses         int
	MultiPressPressedTimeMillis  int
	MultiPressReleasedTimeMillis int
	LongPressDelayMillis         int
	LongPressDurationMillis      int
	// ours: AddPlug, Remove, Rename, SetReachable, SetMeasuredValue (also thermostat-1, lux-1 raw), SetFanPercent (Value, the fan's knob)
	UniqueID  string
	Label     string
	Reachable *bool
	Value     *int32
}

// servePipe runs the commands read from r, one JSON object per line.
func (d *dutBridge) servePipe(r io.Reader) {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		var c pipeCommand
		if err := json.Unmarshal(sc.Bytes(), &c); err != nil {
			d.logf("app pipe: %v", err)
			continue
		}
		d.logf("app pipe: %s", sc.Bytes())
		if err := d.run(c); err != nil {
			d.logf("app pipe: %s: %v", c.Name, err)
		}
	}
}

func (d *dutBridge) run(c pipeCommand) error {
	switch c.Name {
	case "SetOccupancy":
		if c.Occupancy == nil {
			return fmt.Errorf("no Occupancy")
		}
		return d.occ.Occupancy.Report(*c.Occupancy != 0)
	case "SetBooleanState":
		if c.NewState == nil {
			return fmt.Errorf("no NewState")
		}
		return d.cont.State.Report(*c.NewState)
	case "SimulateMultiPress":
		go d.multiPress(c)
		return nil
	case "SimulateLongPress":
		go d.longPress(c)
		return nil
	case "SimulateSwitchIdle":
		return nil
	case "AddPlug":
		d.ops.Lock()
		defer d.ops.Unlock()
		if _, ok := d.plugs[c.UniqueID]; ok {
			return bridge.ErrExists
		}
		return d.addPlug(c.UniqueID, c.Label)
	case "Remove":
		d.ops.Lock()
		defer d.ops.Unlock()
		delete(d.plugs, c.UniqueID)
		return d.br.Remove(c.UniqueID)
	case "Rename":
		return d.br.Rename(c.UniqueID, c.Label)
	case "SetReachable":
		if c.Reachable == nil {
			return fmt.Errorf("no Reachable")
		}
		return d.br.SetReachable(c.UniqueID, *c.Reachable)
	case "SetMeasuredValue":
		if th := map[string]*devices.Thermostat{"thermostat-1": d.thermo, "ac-1": d.ac}[c.UniqueID]; th != nil { // its LocalTemperature
			if c.Value == nil {
				return th.Thermostat.ReportLocalTemperatureUnknown()
			}
			return th.Thermostat.ReportLocalTemperature(int16(*c.Value))
		}
		if c.UniqueID == "lux-1" { // raw MeasuredValue, 10000*log10(lx)+1
			if c.Value == nil {
				return d.lux.Illuminance.ReportUnknown()
			}
			hi, _ := measurement.LuxValue(luxMax)
			if *c.Value < 0 || *c.Value > int32(hi) { // above MaxMeasuredValue the sensor would drop it
				return fmt.Errorf("value out of 0-%d", hi)
			}
			return d.lux.Illuminance.ReportRaw(uint16(*c.Value))
		}
		m := d.meas[c.UniqueID]
		if m == nil {
			return bridge.ErrUnknown
		}
		if c.Value == nil {
			return m.Measurement.ReportUnknown()
		}
		return m.Measurement.Report(*c.Value)
	case "SetFanPercent":
		if c.Value == nil || *c.Value < 0 || *c.Value > 100 {
			return fmt.Errorf("no Value in 0-100")
		}
		return d.fan.FanControl.Report(uint8(*c.Value))
	}
	return fmt.Errorf("unknown command")
}

// multiPress plays the button simulator's multi-press with its timing
// (ButtonEventsSimulator.cpp: pressed and released times per press).
func (d *dutBridge) multiPress(c pipeCommand) {
	s := d.btn.Switch
	n := max(c.MultiPressNumPresses, 1)
	for i := 1; i <= n; i++ {
		_ = s.Env.Run(func() {
			_ = s.SetCurrentPosition(1)
			s.OnInitialPress(1)
		})
		time.Sleep(time.Duration(c.MultiPressPressedTimeMillis) * time.Millisecond)
		_ = s.Env.Run(func() {
			if i > 1 && i <= int(s.MultiPressMax()) {
				s.OnMultiPressOngoing(1, uint8(i))
			}
			s.OnShortRelease(1)
			_ = s.SetCurrentPosition(0)
		})
		time.Sleep(time.Duration(c.MultiPressReleasedTimeMillis) * time.Millisecond)
	}
	_ = s.Env.Run(func() { s.Complete(uint8(min(n, 255))) })
}

// longPress plays the simulator's long press: InitialPress, LongPress after the delay, LongRelease at the end.
func (d *dutBridge) longPress(c pipeCommand) {
	s := d.btn.Switch
	_ = s.Env.Run(func() {
		_ = s.SetCurrentPosition(1)
		s.OnInitialPress(1)
	})
	time.Sleep(time.Duration(c.LongPressDelayMillis) * time.Millisecond)
	_ = s.Env.Run(func() { s.OnLongPress(1) })
	time.Sleep(time.Duration(max(c.LongPressDurationMillis-c.LongPressDelayMillis, 0)) * time.Millisecond)
	_ = s.Env.Run(func() {
		_ = s.SetCurrentPosition(0)
		s.OnLongRelease(1)
	})
}
