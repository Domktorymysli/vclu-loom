# Application API (provisional, M2b)

Status: provisional, 14.12.2026. Architecture open decision 6 is not closed; this is the smallest
shape that runs a Dimmable Light against chip-tool, for review.

## Shape

```go
n, _ := node.New(node.Config{Store: store, Clock: clock.Real(), Post: post, ...}) // Post: the loop
go runLoop()                                     // Add and Remove wait for the loop (run at once on it)

env := n.Env(1)
env.Driver = bus                                 // optional: one ordered driver for a shared bus (one CLU)
lamp := devices.NewDimmableLight(env, devices.LightConfig{
	SetOn:    func(on bool) error { return clu.Switch("CLU212345678.DOU0001", on) },
	SetLevel: func(level uint8) error { return clu.Dim("CLU212345678.DIM0001", level) },
})
if err := n.Add(lamp.Endpoint); err != nil { ... } // from any goroutine, or a node callback

err = lamp.OnOff.Report(true)                    // state seen at the wall; any goroutine
err = lamp.Level.Report(200)
_ = n.Remove(1)                                  // stops it, deletes its stored state, PartsList changes
```

- **Attestation**: `node.Config.Att` takes the device's DAC, PAI, key and CD. For development,
  `devcreds.Attestation()` gives connectedhomeip's public 0xFFF1/0x8000 test set (BasicInfo and
  the onboarding payload use `devcreds.VendorID`/`ProductID`): test only, Apple Home shows the
  accessory as uncertified, Google Home needs a developer project for that VID/PID.
- **Loop**: the node runs on one goroutine, fed by `Config.Post` and `Receive`. On it run
  `Config.OnAttributeChanged`, `Config.Logf` (also during `New`), the `Advertiser`, and functions
  queued with `Env.Run`; they must not block. `node.Do`, and what uses it (`Add`, `Remove`, bridge
  methods), runs at once when called from them; called from the loop goroutine outside the node's
  code (the application's own select) it deadlocks.
- **Commissioning window**: opened at start while the node has no fabric, for
  `Config.WindowTimeout` (15 minutes by default; 5.4.2.3.1 allows 3 to 15). The application
  re-opens it on a user action with `OpenCommissioningWindow(0)`, also after 20 failed PASE
  attempts closed it.
- **Fabrics**: `RemoveFabric(index)` (any goroutine, waits for the loop) removes a paired
  ecosystem as its RemoveFabric command would: Leave event, ACL, group keys, scenes, events,
  sessions and subscriptions of that fabric; the others stay. After the last one the window
  stays closed until `OpenCommissioningWindow`. `Fabrics()` and `Sessions()` are loop-only, for reading.
  `CASESessions()` counts the active CASE sessions as of the loop's last turn; it never waits,
  so any goroutine may call it, also after `Close` (then 0).
  Called from a callback during a command of that fabric, the command gets no answer (its session goes).
- **Endpoint** (`endpoint.New(env, deviceTypes, servers...)`): device types plus cluster servers;
  the Descriptor is added. `node.Add`/`node.Remove` post to the loop and wait; a PartsList change
  of endpoint 0 goes through the change hook. `Remove` deletes `attr.<ep>.*` and `scenes.<ep>.*`,
  so a reused ID starts clean.
- **Env** (`node.Env(id)`): the loop (`Post`), clock, store, change hook (`Changed`), where callbacks
  run (`Go`), and the `Driver` ordering them. Without `node.Config.Post` the node takes no calls
  from other goroutines: `Report` answers `endpoint.ErrNoLoop`. `Run` never blocks its caller (the
  hand-off to `Post` happens on another goroutine), so a Report from the loop cannot deadlock.
  After `Close` (node Close, Remove) no timer, output or Run gets through.
- **Behaviors**: typed state with loop-only getters and setters named after the attributes,
  `New(env, Config)` loading non-volatile attributes, `Stop()` ending timers.
- **Outputs**: commands run on the loop; their effect leaves through outlets on one **Driver per
  device**: callbacks run outside the loop, one at a time, in command order; a newer value of the
  same output replaces a waiting one and moves to the end (after Off, the level restore reaches the
  lamp before the off). Errors are logged.
- **Command results** (decided 14.12.2026): a command is answered after the callbacks it drove
  returned (`endpoint.Env.Command` over `im.Context.Defer`): SUCCESS when all returned nil, FAILURE
  for an error (an `im.Status` error gives that status), TIMEOUT when they did not return within
  `node.Config.InvokeTimeout` (`im.DefaultInvokeTimeout`, 5 s). The request is acknowledged at once, so the controller does not
  retransmit meanwhile. A failed value is reverted to the last confirmed one (the last value a
  callback accepted, the start value or a `Report`) and subscribers see it; a failure is not
  reverted when a newer value was sent since (that one decides). A command whose value was replaced
  in the Driver before it ran is answered with the outcome of the value that replaced it. Level
  transitions are answered at their start; a failing step stops the transition and reverts.
- **Reports**: `Report(v)` sets the attribute without calling the output back. Level ignores the
  current value and values it sent itself (echoes), and clamps to MinLevel..MaxLevel. On/Off resets
  OnTime/OffWaitTime as for a level command.
- **Persistence**: unchanged values are not rewritten; transition steps are written at most once per
  `endpoint.SaveDelay` (2 s), settled values (end, Stop, Report, a new command) at once.

## Open points for review

1. ~~**Answer later.**~~ Decided 14.12.2026: answered after the application (see Command results).
   `im` holds the response (`Context.Defer`, a `Deferred` completed on the loop), acknowledges the
   request at once (CHIP `FlushAcksRightAwayOnSlowCommand`) and answers TIMEOUT at
   `Config.InvokeTimeout` (5 s), below a CHIP client's response timeout (round trip + 2 s, about
   10.5 s on a LAN). At most 8 waiting invokes per session (a scene of 8 lights from one hub)
   and 32 in all, a fabric at most an equal share; past them BUSY. `node.Config` sets
   `InvokeTimeout`, `MaxPendingInvokesPerSession` and `MaxPendingInvokes`.
2. **Reports.** Every change goes to `endpoint.Env.Changed(Change{Endpoint, Cluster, Attribute,
   Quiet})`; `node.attributeChanged` marks non-quiet changes dirty in the report engine
   (`im.Server.MarkDirty`); application servers are `im.DirtyReporter`s, so their data versions
   (bumped on every change, quiet ones included) are not watched. Quiet marks countdowns and fade
   steps (CHIP's AttributeChangeType::kQuiet). Add/Remove report endpoint 0's PartsList; Remove
   marks the removed endpoint dirty, so concrete subscription paths into it report
   UNSUPPORTED_ENDPOINT and wildcard ones stop including it.
3. ~~Output errors~~: decided 14.12.2026, a failed callback reverts the attribute (see Command results).
4. `devices` vs `bridge`: bridged lights need the same composition under an Aggregator with
   Bridged Device Basic Information (M3).
5. Fabric-scoped application state (scene tables) is dropped by `node` calling `RemoveFabric(uint8)`
   on any cluster that has it.

## Bridge (M3)

```go
br, _ := bridge.New(n, bridge.Config{})          // Aggregator on endpoint 1; waits for the loop

env, _ := br.Env("CLU212345678.DOU0001")         // the device's endpoint: stored, or the next new one
plug := devices.NewOnOffPlugInUnit(env, devices.OnOffConfig{
	SetOn: func(on bool) error { return clu.Switch("CLU212345678.DOU0001", on) },
})
_, _ = br.Add(bridge.Device{UniqueID: "CLU212345678.DOU0001", Name: "Kitchen socket"}, plug.Endpoint)
_ = plug.OnOff.Report(true)                      // state seen at the wall

env, _ = br.Env("CLU212345678.ANA0001")
t, _ := devices.NewTemperatureSensor(env, devices.SensorConfig{})
_, _ = br.Add(bridge.Device{UniqueID: "CLU212345678.ANA0001", Name: "Hall"}, t.Endpoint)
_ = t.Measurement.Report(2150)                   // 21.50 °C

env, _ = br.Env("CLU212345678.DIN0001")
b, _ := devices.NewGenericSwitch(env, devices.SensorConfig{})
_, _ = br.Add(bridge.Device{UniqueID: "CLU212345678.DIN0001", Name: "Door button"}, b.Endpoint)
_ = b.Switch.Click(1)                            // a click; Click(2) a double click, LongPress()

env, _ = br.Env("CLU212345678.ROL0001")         // positions: 0 fully open, 10000 fully closed
cover, _ := devices.NewWindowCovering(env, devices.WindowCoveringConfig{
	GoToLift: func(pos uint16) error { return clu.Roll("CLU212345678.ROL0001", 100-pos/100) },
	Stop:     func() error { return clu.Stop("CLU212345678.ROL0001") },
})                                               // Tilt: true adds the slats (GoToTilt)
_, _ = br.Add(bridge.Device{UniqueID: "CLU212345678.ROL0001", Name: "Living room"}, cover.Endpoint)
_ = cover.Covering.ReportLift(2500)              // where it is; during a move, as it goes
_ = cover.Covering.ReportLiftMotion(windowcovering.Closing) // also from a wall switch; ReportTiltMotion for the slats
_ = cover.Covering.ReportLiftMotion(windowcovering.Stopped) // the target becomes the position

env, _ = br.Env("CLU212345678.THE0001")
th, _ := devices.NewThermostat(env, devices.ThermostatConfig{    // heating; 0.01 °C
	SetHeatingSetpoint: func(c int16) error { return clu.SetPoint("CLU212345678.THE0001", c) },
	SetSystemMode:      func(m thermostat.SystemModeEnum) error { return clu.Heat(m == thermostat.SystemModeHeat) },
})
_, _ = br.Add(bridge.Device{UniqueID: "CLU212345678.THE0001", Name: "Living room"}, th.Endpoint)
_ = th.Thermostat.ReportLocalTemperature(2134)   // also ReportHeatingSetpoint, ReportSystemMode, ReportHeating

env, _ = br.Env("CLU212345678.AC0001")           // an air conditioner with one target temperature
ac, _ := devices.NewThermostat(env, devices.ThermostatConfig{Cooling: true, FanOnly: true, Dry: true,
	SetHeatingSetpoint: func(c int16) error { return clu.Target("CLU212345678.AC0001", "heat", c) }, // used in Heat
	SetCoolingSetpoint: func(c int16) error { return clu.Target("CLU212345678.AC0001", "cool", c) }, // used in Cool
	SetSystemMode:      func(m thermostat.SystemModeEnum) error { return clu.Mode("CLU212345678.AC0001", m) },
})                                               // CoolingOnly if it cannot heat; no Auto (below)
_, _ = br.Add(bridge.Device{UniqueID: "CLU212345678.AC0001", Name: "Bedroom AC"}, ac.Endpoint)
_ = ac.Thermostat.ReportCoolingSetpoint(2400)    // also ReportCooling, ReportRunningState

env, _ = br.Env("CLU212345678.AOU0001")
fan := devices.NewFan(env, devices.FanConfig{     // Off/Low/Medium/High; SpeedMax, Step, Auto optional
	SetFan: func(s fancontrol.Setting) error { return clu.Analog("CLU212345678.AOU0001", s.Percent) }, // 0-100, null in Auto
})
_, _ = br.Add(bridge.Device{UniqueID: "CLU212345678.AOU0001", Name: "Bathroom fan"}, fan.Endpoint)
_ = fan.FanControl.Report(40)                    // the setting seen at the device; ReportMode(Auto) for a mode, ReportCurrent(p) while it ramps

env, _ = br.Env("CLU212345678.LED0001")
led := devices.NewExtendedColorLight(env, devices.ColorLightConfig{ // MinMireds/MaxMireds: 153/500 by default
	SetOn:    func(on bool) error { return clu.Switch("CLU212345678.LED0001", on) },
	SetLevel: func(l uint8) error { return clu.Dim("CLU212345678.LED0001", l) },
	SetColor: func(c colorcontrol.Color) error { r, g, b, w := c.RGBW(); return clu.RGBW("CLU212345678.LED0001", r, g, b, w) },
})
_, _ = br.Add(bridge.Device{UniqueID: "CLU212345678.LED0001", Name: "Living room LED"}, led.Endpoint)
h, s, l := colorcontrol.FromRGB(255, 120, 0)     // what the module shows
_ = led.Color.ReportHueSat(h, s)                 // also ReportXY, ReportColorTemperature
_ = led.Level.Report(l)

env, _ = br.Env("CLU212345678.ANA0002")
lux, _ := devices.NewLightSensor(env, devices.LightSensorConfig{MinLux: 1, MaxLux: 1e5}) // or raw Min/Max
_, _ = br.Add(bridge.Device{UniqueID: "CLU212345678.ANA0002", Name: "Terrace"}, lux.Endpoint)
_ = lux.Illuminance.ReportLux(320)               // 10000*log10(lx)+1; 0 below 1 lx or the sensor's minimum

_, _ = br.Prune()                                // after the start-up set: forget devices not declared
_ = br.Rename("CLU212345678.DOU0001", "Socket")
_ = br.SetReachable("CLU212345678.ANA0001", false) // the CLU does not answer
_ = br.Remove("CLU212345678.DIN0001")            // its number stays retired
```

- **Numbers** (decided 15.12.2026): a device keeps its endpoint number across restarts and
  removals, forever with its UniqueID; a new device gets one above every number used before
  (9.2.10), and a number is never given to another device. The application declares its set at
  each start (Env + Add per device), then calls `Prune`.
- **UniqueID attribute** (decided 15.12.2026): an HMAC-SHA-256 of the application's key under a
  random salt stored with the bridge (32 hex characters): stable, reveals nothing of the key,
  changes with a factory reset (9.13.5.3).
- **Names** (decided 15.12.2026): `Device.Name` is NodeLabel; a label a controller wrote stays
  until the application renames the device (a new `Device.Name` or `Rename`); `Config.OnRename`
  hears about controller writes.
- **Fan**: FanMode, PercentSetting and SpeedSetting reach `SetFan` together as one `Setting`;
  when it returns nil, PercentCurrent and SpeedCurrent take that setting. Attribute writes are
  answered at once (the IM holds only invoke responses); a failed `SetFan` reverts the setting,
  and Step waits for it like the other commands.
- **Outputs at creation**: a native light drives its outputs with the stored value (after
  StartUpOnOff/StartUpCurrentLevel) when built, as a lamp at power-up. A device built on
  `br.Env` is bridged (`endpoint.Env.Bridged`): nothing reaches its callbacks until a command,
  StartUp* are not applied, the stored value shows until the application's `Report`. `Report` the
  real state right after `Add`: until then a command equal to the stored value does not reach the callback.
- **Commands**: bridged devices answer like native ones (Command results above); a device with
  Reachable false gets FAILURE at once for commands and attribute writes, without its callback
  (as connectedhomeip bridge-app).
  Attribute writes (a thermostat's setpoint, limits, SystemMode) are answered at once: the IM
  holds only invoke responses; a failed callback reverts the value. SetpointRaiseLower waits.
  `Report` what the device shows after the callback returned: a Report made while a value is
  still on its way shows until the next Report, even when the callback then accepts the value.
  A thermostat with heating and cooling has two setpoints; the device applies the one of its
  mode. `Auto` keeps them a deadband apart (2.0 °C): a setpoint written (or reported) closer
  moves the other one, which goes to its own callback (CHIP Setpoints::Fix); a failed callback
  only reverts its own setpoint. Use Auto only for a device with separate heating and cooling
  targets: on one target the two callbacks overwrite each other.
  `AbsMinHeat`/`AbsMaxHeat`/`AbsMinCool`/`AbsMaxCool` are the absolute limits; each 0 takes
  its own default.
- **Color light**: `SetColor` gets the color in its mode at full brightness (the level scales it);
  `Color.RGB`/`RGBW` give the channels. A transition hands over a value per 100 ms tick (the
  Driver keeps the latest) and is answered at its start; a jump (TransitionTime 0) is answered
  when `SetColor` returned (an error: FAILURE, the last color it took back, also across modes).
  While the light is off, color commands run only with ExecuteIfOff (Options or the command's
  mask/override). A `Report` of the current color, or of a color still on its way to `SetColor`
  (within 2 per RGB channel), is its echo and changes nothing; once `SetColor` returned, any
  other color reported is real, an earlier one too.
- **Window covering**: a command sets the target and OperationalStatus moves at once; it is
  answered when `GoToLift`/`GoToTilt`/`Stop` returned (an error: FAILURE, the target back to the
  last accepted one). The lift stops when a reported position reaches the target; for a stop
  elsewhere (obstacle, wall switch, coarse positions) report `ReportLiftMotion(Stopped)`. Report only the axis whose motion changed. A failed
  callback shows the axis where it is (target = position) with the motion last reported.
- **Events**: servers log their events (StateChange, OccupancyChanged, the switch events,
  ReachableChanged) in the node's event log through `endpoint.Env.Events`, which `node.Env` fills.
- Bridge methods wait for the loop, like `node.Add` (and run at once from a node callback, e.g. to
  map `OnAttributeChanged` back to a device with `Endpoint`); `Report` methods of the servers post
  and return.

## Controller (M5)

```go
store, _ := storage.Dir("/var/lib/vclu/matter-controller")     // CA keys 0600
ctrl, _ := controller.New(controller.Config{
	Store:       store,
	Attestation: controller.AttestationConfig{PAAs: paas},          // DirTrustStore(dir); AllowTestDevices for CHIP test devices
})
n, err := ctrl.Commission(ctx, controller.CommissionRequest{Code: "MT:Y.K90AFN00KA0648G00", Label: "Kitchen"})
// err is a *controller.CommissionError naming the step; the node's fail-safe was disarmed

node, _ := ctrl.Node(n.NodeID)                                   // a client.Node; CASE made and reused as needed
_ = node.Toggle(ctx, 1)
on, _ := node.OnOff(ctx, 1)
lvl, _ := client.ReadAttribute(ctx, node, 1, levelcontrol.ID, uint32(levelcontrol.AttributeCurrentLevel), client.Nullable(client.DecodeUint8))
sub, _ := node.Subscribe(ctx, req, client.SubscribeOptions{OnReport: f, Resubscribe: true}) // callbacks off the loop, in order

w, _ := ctrl.OpenCommissioningWindow(ctx, n.NodeID, controller.WindowOptions{}) // w.QRCode, w.ManualCode for Apple/Google/HA
_ = ctrl.RemoveNode(ctx, n.NodeID, controller.RemoveOptions{})               // RemoveFabric on the node, then forget
```

- **Commission** takes a QR or manual code (or a `Payload`: passcode and discriminator) and,
  optionally, `Address` of a node in commissioning mode (no mDNS needed): that is how a phone
  that did BLE and Wi-Fi hands a node over (Android's CommissioningService gives the address,
  passcode and discriminator; iOS MatterSupport gives the onboarding payload of the window it
  opened, found here by discriminator).
- **Sessions**: CASE per node, found by operational mDNS (last known address as fallback),
  resumed from stored records after a restart; a session that stops acknowledging is dropped
  and the next call makes a new one. Reads retry once on a new session; invokes and writes
  do not (not idempotent).
- **Subscriptions** keep themselves alive: a lapse past max interval plus the round trip
  resubscribes with CHIP's backoff and asks only for newer events.
