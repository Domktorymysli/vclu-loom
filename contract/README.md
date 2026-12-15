# Contract checks

Checks of vclu-loom against the official Matter reference implementation
(connectedhomeip), each with tests proving the check itself catches errors.

## Level 1: TLV differential contract (`make contract`, CI)

`contract/tlv` generates 3000 random TLV trees from a fixed seed (every integer width
and boundary, floats with NaN, infinities and -0, multibyte UTF-8, octet strings up to
4-byte lengths, nested structures, arrays and lists, every tag form) and checks both
directions against the connectedhomeip python TLV codec
(`third_party/connectedhomeip/python-tlv`, through `ref.py`):

- (a) bytes from our `Writer` decode in the reference to the same values;
- (b) bytes from the reference decode with our `Reader` to the same values;
- both sides encode minimally, so the bytes must match too.

Known differences are counted in the output, not hidden:

- the reference writer crashes on 8-byte fully-qualified tags (`struct.pack` with five
  values for four fields); those trees are checked in direction (a) only, and
  `TestReferenceWriterFullyQualified8` fails when upstream fixes it;
- a fully-qualified tag of vendor 0, profile 0 is the common-profile tag (a connectedhomeip
  convention, kCommonProfileId 0; the spec does not give the common profile's numbers);
  both codecs write and read it in the common form, so expected values are mapped first;
- the reference `TLVList` takes only context or anonymous tags, so list members with
  profile tags are only round-tripped through our own codec.

`TestContractCatchesMutants` runs the same contract with deliberately broken codecs
(no sign extension, narrowed ints, float64 written as float32, dropped or changed tags,
truncated octet strings, uint read as int) and requires a mismatch for each;
`TestContractCatchesNonMinimalWidth` does the same for a byte-only difference.

Plain `go test ./...` skips the reference tests; `make contract` sets `LOOM_CONTRACT=1`
and fails if python3 is missing. Python stdlib only.

## Level 2: certification tests (`contract/cert`, local or manual workflow)

The connectedhomeip python certification tests (`TC_*.py`) run from the
`chip-cert-bins` image against a commissionable DUT. Each milestone has a list file
(`contract/cert/m1.txt`, ...) with the TCs it must pass. A list only grows: a TC that
passed once stays, and removing one needs a reason in the commit. See
[cert/README.md](cert/README.md).

## Level 3: PASE with chip-tool (`contract/pase`, manual)

`contract/pase/run.sh` runs chip-tool's PASE against a minimal vclu-loom responder in one
container; it passes when the responder decrypts chip-tool's first message on the new
session. See `contract/pase/README.md`.

## Level 4: commissioning, CASE and the first read with chip-tool (`contract/m1`, manual)

`contract/m1/run.sh` runs `cmd/loom-dut` and chip-tool in one host-networked container:
`chip-tool pairing onnetwork-long` finds the DUT through our mDNS responder and commissions it
(PASE, attestation with CHIP's development credentials, CSR, AddTrustedRootCertificate, AddNOC,
operational discovery, CASE, CommissioningComplete), then three `basicinformation` reads run, each
over a new CASE session. PASS on 14.12.2026; see `contract/m1/README.md`.

Covered against chip-tool: PASE, the commissioning clusters, CASE (Sigma1-3 both ways, our
responder) and Interaction Model read and invoke. Not covered: CASE resumption (chip-tool did not
offer it across processes). The certification TCs in `contract/cert/m1.txt` are next.

## Level 5: subscriptions and events with chip-tool (`contract/m2`, manual)

`contract/m2/run.sh`: after commissioning, `basicinformation read-event start-up`, then
`basicinformation subscribe node-label 1 10` in chip-tool's interactive mode while a second
chip-tool process writes NodeLabel; the subscription must report the new value and stay alive
through a max-interval report. PASS on 14.12.2026; see `contract/m2/README.md`.

## Level 6: a Dimmable Light with chip-tool (`contract/m2-light`, manual)

`contract/m2-light/run.sh` runs `cmd/loom-dut -light`: chip-tool commissions it, toggles On/Off and
moves the level to 128 on endpoint 1, reads them back, the DUT restarts over the same store and the
values are read again; then a subscriber gets the toggle from a second chip-tool, an application
Report (SIGUSR1, a wall switch) and a new level. PASS on 14.12.2026; see `contract/m2-light/README.md`.

## Level 7: a second admin, Home Assistant's Matter server (`contract/m2-ha`, manual)

`contract/m2-ha/run.sh`: chip-tool commissions `loom-dut -light` (port 5542, discriminator 3842) and
opens an enhanced commissioning window; python-matter-server (HA's Matter server, own container)
commissions it over its WebSocket API as a second fabric. Both control the light and see each other's
changes, matter-server resubscribes after a DUT restart with CASE resumption, chip-tool removes its
fabric, then opens a basic window and matter-server joins again. PASS (24/24) on 14.12.2026; see
`contract/m2-ha/README.md`.

## Level 8: the official certification tests on the light (`contract/certtests`, manual)

`contract/certtests/run.sh` runs 68 python and 24 YAML certification TCs (commissioning, core,
Access Control, Interaction Model, On/Off, Level Control, Identify, Groups, Scenes) against
`loom-dut -light` with an honest PICS. On 14.12.2026: python 48 pass, 15 fail, 5 not applicable;
YAML 19 pass, 5 fail. The failures are missing features (groups with keys, UpdateNOC, VID
verification, DelayReportData), the development credentials and two harness limits; see
`contract/certtests/RESULTS.md`.

## Level 9: the bridge with chip-tool and Home Assistant (`contract/m3-bridge`, manual)

`contract/m3-bridge/run.sh` runs `loom-dut -bridge` (UDP 5544, discriminator 1544): chip-tool
commissions it with its QR code, reads the PartsLists and Bridged Device Basic Information, toggles a
plug, reads both sensors and a ReachableChanged event, and a subscriber sees a device added, renamed
and removed at runtime; endpoints survive a restart. `ha.sh` adds python-matter-server as a second
fabric and checks it sees the bridged devices and a runtime add. PASS 20/20 and 8/8 on 15.12.2026;
see `contract/m3-bridge/README.md`.

## Level 10: the official certification tests on the bridge (`CERT_DUT=bridge contract/certtests/run.sh`)

16 python and 9 YAML TCs (composition, Bridged Device Basic Information, sensors, Switch, IDM, ACE
by device type): python 13 pass, 2 fail (known gaps of the light), 1 not applicable; YAML 9 pass.
See `contract/certtests/RESULTS.md`.

## Level 11: our controller against CHIP's apps, chip-tool and Home Assistant (`contract/m5`, manual)

`contract/m5/run.sh` runs `cmd/loom` (the controller as a CLI, a new process per step): it
commissions `chip-lighting-app` by QR code and `loom-dut -bridge` by manual code at an address,
reads, toggles and subscribes, resumes CASE in each new process and resubscribes after the app
restarts; joins `chip-all-clusters-app` as second admin after chip-tool, opens a window for a
third chip-tool fabric and removes itself; and lets python-matter-server join `loom-dut -light`
through its window. PASS (28/28) on 15.12.2026; see `contract/m5/README.md`.
