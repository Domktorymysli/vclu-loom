# vclu-loom

A pure Go implementation of the Matter smart home specification, as a library: device, bridge and controller.

Status: early development, no release, API not stable. Milestones M0-M3 of
[docs/architecture.md](docs/architecture.md) are done on the device side: a Root Node, a Dimmable
Light and a bridge (Aggregator with on/off lights and plugs, dimmable lights, temperature, humidity,
contact, occupancy sensors and a generic switch) are commissioned over IP and tested with chip-tool,
the connectedhomeip certification test scripts (python and YAML, part of them pass:
[contract/certtests/RESULTS.md](contract/certtests/RESULTS.md)) and Home Assistant's
python-matter-server ([contract/](contract/README.md)). M5 adds a controller: it commissions
devices over IP, reads, subscribes, invokes and writes, and joins or opens multi-admin windows; it is
tested against connectedhomeip's example apps, chip-tool and python-matter-server
([contract/m5](contract/m5/README.md)). No Wi-Fi or Thread network setup yet. Not tested yet with Apple Home, Google Home or
Alexa. Not certified.

The test device (`cmd/loom-dut`) uses connectedhomeip's development attestation credentials (test
vendor ID 0xFFF1, product ID 0x8000), so Apple Home shows it as an uncertified accessory and Google Home
needs a developer project with that VID/PID. Production credentials (vendor ID, DAC, PAI and
Certification Declaration, given in `node.Config.Att`) are the integrator's decision.

vclu-loom is not certified by the Connectivity Standards Alliance. "Matter" is a trademark of the Connectivity Standards Alliance.

License: Apache-2.0, see [LICENSE](LICENSE) and [NOTICE](NOTICE).
