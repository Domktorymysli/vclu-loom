# Certification tests against loom-dut -light

    contract/certtests/run.sh [python | yaml] [TC ...]

The official connectedhomeip certification tests, run the way the CSA Test Harness runs them:
python TCs (`src/python_testing`, packaged in the pinned `chip-cert-bins` image
`5de501020570e0d9d3fd1facd65e0775790e2b44`) through `contract/cert/run.sh`, and YAML TCs
(`src/app/tests/suites/certification`) through `chip-tool interactive server` and the chipyaml
runner from a sparse checkout of the same commit (`out/chip-src`, ~15 MB). Each TC gets a fresh
`loom-dut -light` (Root Node + Dimmable Light on endpoint 1) inside the image's container, UDP 5541,
discriminator 2841, PICS `loom-dut-light.pics` (only what is implemented). Lists: `python.txt`,
`yaml.txt`. Logs: `out/certtests/`. No image beyond the one `contract/cert` already pins.

## Result on 14.12.2026 (M-series Mac, Docker Desktop, arm64), at commit 6414e11

| Set | Pass | Fail | Skip (not applicable) |
|---|---|---|---|
| Python, 68 TCs | 48 | 15 | 5 |
| YAML, 24 TCs | 19 | 5 | 0 |

The first run (before the fixes below) gave python 37 pass / 29 fail / 5 skip and YAML 17 / 9
(two Wi-Fi-only CNET YAML tests since dropped from the list).

Pass by area: secure channel and commissioning (SC_3_1, 3_2, 3_4, 3_6, 4_3), Administrator
Commissioning (CADMIN_1_3_4, 1_5, 1_9, 1_10, 1_11, 1_15, 1_19, 1_22, 1_25), General Commissioning
(CGEN_2_1, 2_4), Network Commissioning Ethernet (CNET_1_4), Operational Credentials (OPCREDS_3_1,
3_2, 3_4; YAML 3_7), attestation (DA_1_5, DA_1_7), Access Control (ACL_2_2, 2_4, 2_6, 2_8, 2_9, 2_10;
YAML ACL_2_1), access enforcement (ACE_1_2-1_5; YAML ACE_1_1), Interaction Model (IDM_1_2, 1_4, 2_2,
2_3, 3_2, 4_2, 4_3, 5_2, 9_1), Basic Information (BINFO_2_1, 2_2), device composition
(TC_DeviceBasicComposition, all 9 checks), light (OO_2_8, LVL_2_3, I_2_4, S_2_6; YAML OO_2_1, 2_2,
2_3, 2_6, LVL_2_1-7_1, I_2_1-2_3, G_2_1, S_2_1). Skipped by PICS: OPCREDS_3_8, ACL_2_3, 2_5, 2_7,
BINFO_3_1.

### Failures

| TC | Reason | Kind |
|---|---|---|
| SC_5_1, SC_5_2, ACE_1_6, OO_2_7, LVL_9_1, G_2_2, S_2_3, S_2_5; YAML GRPKEY_2_1, GRPKEY_2_2, G_2_4, S_2_2, S_2_4 | KeySetWrite / GroupKeyMap write answer RESOURCE_EXHAUSTED: only the IPK key set exists | gap: groups with keys, groupcast |
| RR_1_1 | step 11: MaxGroupsPerFabric 0 < 4 × group clusters | gap: groups |
| OPCREDS_3_5 | step 7: a valid UpdateNOC answers FAILURE | gap: UpdateNOC (preconditions only) |
| DeviceConformance | OperationalCredentials commands 0x0C-0x0E (VID verification, mandatory in 1.4.2) missing; everything else conforms | gap: VID verification |
| IDM_1_5 | report 5 ms after an Invoke with DelayReportData, 1000 ms expected | gap: DelayReportData (newer IM feature) |
| DA_1_2 | VendorID 0xFFF1 out of range: outside the CI PICS the test rejects test vendor IDs | expected with the CHIP development credentials |
| CGEN_2_2 | step 44: after TH2's fabric is removed, TrustedRootCertificates still lists the pending root added under TH1's fail-safe (2, test wants 1). The test takes its cert path (no CI PICS) with PIXIT.CGEN.FailsafeExpiryLengthSeconds 1, shorter than the 900 s fail-safe it armed; chip-lighting-app passes because its fabric table drops the pending root there. The spec does not require that; left as is | test/PIXIT, differs from CHIP |
| SC_4_1 | commissioning with the QR (or manual) code: PASE and commissioning succeed on the DUT, then the controller keeps trying PASE to the commissionable records still in avahi's cache (16 VM interfaces, 1 s goodbye TTL) and reports "Incorrect state" | harness (Docker Desktop VM), not seen with discriminator + passcode |

Left out of `python.txt`: TestReadSubscribeAceExistenceErrors (needs the UnitTesting cluster and
endpoint 2), TC_IDM_10_7 (NFC only), TC_BINFO_3_2 (an operator changes the configuration).

## Bugs found and fixed (each with a test that fails without the fix)

| Commit | TC | Fix |
|---|---|---|
| e43a0d2 | DeviceConformance | SpecificationVersion 1.6.1 / DataModelRevision 21 claimed over 1.4.2 clusters; now 1.4.2 / 19 |
| 9d084bb | YAML OO_2_3 | OnTime/OffWaitTime countdown drifted by the loop's latency (3 tenths left after 30 s) |
| 59d9f30 | DeviceBasicComposition, YAML ACE_1_1 | General Diagnostics (mandatory on the Root Node) was missing |
| 2a62220 | CGEN_2_4 | SetRegulatoryConfig out of the enum: ValueOutsideRange response, not CONSTRAINT_ERROR |
| cbef7ef | OPCREDS_3_4 | UpdateNOC without a CSR: MissingCsr response, CHIP's order of checks |
| 94cfccf | CADMIN_1_19 | a report IB that fit a Read overflowed a subscription report by up to 9 bytes; the subscription died ("message too large") |
| 4898a22 | CADMIN_1_25 | AdminFabricIndex not nulled when the window's fabric is removed |
| b2422e6 | ACL_2_4, ACL_2_10 | Group subjects are Group IDs in the ACL attribute (CHIP AclStorage) |
| 69248e6 | ACL_2_6, ACL_2_8 | AccessControlEntryChanged for AddNOC's admin entry; one Added per list append |
| 9669c56 | ACL_2_4 | an out-of-range value in an ACL entry is CONSTRAINT_ERROR |
| 6414e11 | S_2_6 | scene RemainingCapacity and room count the whole shared table |

## Harness notes

- Basic-composition tests race PASE against CASE with the setup code; our goodbye leaves the
  commissionable record 1 s in the controller's avahi cache, so `@precommission` commissions in a
  run of its own first (TC_DeviceBasicComposition, TC_DeviceConformance, TC_IDM_4_3).
- Discriminator: the first full run used 3841. A manual pairing code carries only the 4-bit short
  discriminator, so another agent's Home Assistant (commissioning its own DUT, 3840, by manual
  code) commissioned our DUT once (a stray fabric, node 2, and one Toggle). That run was stopped
  and discarded; every result above comes from later runs with discriminator 2841 (short 11) and a
  fresh state directory per TC.

## The bridge (`CERT_DUT=bridge`), 15.12.2026 (M-series Mac, Docker Desktop, arm64)

`loom-dut -bridge` (Aggregator 1, plug 2, On/Off Light 3, Dimmable Light 4, temperature 5, humidity 6,
contact 7, occupancy 8, Generic Switch 9) on UDP 5544, discriminator 1544, PICS
`loom-dut-bridge.pics`; the python tests' `--app-pipe` commands drive the DUT through
`/tmp/loom_app_pipe` as connectedhomeip CI drives its example apps.

| Set | Pass | Fail | Skip (not applicable) |
|---|---|---|---|
| Python, 16 TCs (`bridge-python.txt`) | 13 | 2 | 1 |
| YAML, 9 TCs (`bridge-yaml.txt`) | 9 | 0 | 0 |

Pass: TC_DeviceBasicComposition (all 9 checks: DESC_2_1, DESC_2_2, DT_1_1, IDM_10_1, IDM_11_1,
IDM_12_1, PS_3_1, SM_1_1, SM_1_2 over every endpoint), TC_BRBINFO_2_1, TC_TMP_2_1, TC_BOOL_2_2,
TC_OCC_2_1, 2_2, 2_3, 3_1, 3_2, TC_SWTCH (2.3, 2.4, 2.5; 2.2 latching and 2.6 Action Switch skipped
by the features), TC_IDM_2_2, TC_IDM_4_2, TC_ACE_1_4 on the bridged plug (device-type ACL target
0x010A); YAML TMP_2_2, RH_2_1, RH_2_2, BOOL_2_1, SWTCH_2_1, OO_2_1, OO_2_2 (plug), LVL_2_1 (dimmer),
I_2_1. Skipped: TC_BRBINFO_3_1 (no ProductAppearance).

Failures, both known from the light: TC_DeviceConformance (only Operational Credentials commands
0x0C-0x0E, VID verification; nothing of the bridge) and TC_OO_2_7 (KeySetWrite RESOURCE_EXHAUSTED,
groups with keys). Test_TC_RH_2_1 failed in the first run with a null MinMeasuredValue (the YAML
computes `CurrentMinMeasured + 1`; null is valid for "unknown"); the DUT now declares its sensors'
ranges and it passes.

Left out: TC_BRBINFO_3_2 (ConfigurationVersion of a bridged device, not served), TC_BRBINFO_4_1
(bridged ICDs), TC_ECOINFO_* (Ecosystem Information, fabric sync), Test_TC_BR_* and
Test_TC_BRBINFO_2_2 (manual steps only).

Rerun on 15.12.2026 after the rebase on the deferred command responses (bridged commands answered
after their callbacks, FAILURE when unreachable): the same, python 13 pass / 2 fail (the same two) /
1 not applicable, YAML 9/9.

Fan (endpoint 12, 17.12.2026): TC_FAN_2_1, 3_1, 3_2, 3_5 and Test_TC_FAN_2_2 pass. TC_FAN_3_1 failed
first ("3 != 2 Number of FanMode reports doesn't match the number of PercentSetting reports"): it
subscribes to each attribute separately (5 subscriptions on one session) and counts the reports
right after reading FanMode, but our reports went out from a timer after the write's answer, at
most 2 per session in flight, so the last PercentSetting report came after the count. Reports due
after a request now start at the end of that request, before the next one is handled (CHIP
schedules its engine for the next turn of its event loop instead), and a session may have up to 8
in flight while half of the 16 slots are free, 2 always (node TestFanReportsBeforeNextAnswer, im
TestReportDue*, TestReportSlotsShared); TC_FAN_3_1 then passed 4 runs of 4.

Rerun on 17.12.2026 with the Window Covering (10), Thermostat (11) and Fan (12), after the report
change above: python 18 pass / 2 fail / 1 not applicable (the same two: TC_DeviceConformance with
only Operational Credentials 0x0C-0x0E, TC_OO_2_7 KeySetWrite), YAML 25/25 (14 WNCV, TSTAT_2_1,
FAN_2_2 added); new python TCs TC_TSTAT_2_2, TC_FAN_2_1, 3_1, 3_2, 3_5 pass.

Air conditioner (ac-1: a thermostat with heating, cooling and AUTO; endpoint 14 once the color
light is on 13, 13 on its own branch), 17.12.2026, with its TSTAT PICS from
`loom-dut-bridge-ac.tstat.pics`: TC_TSTAT_2_2 (the cooling and deadband steps) and TC_TSTAT_2_3
pass, Test_TC_TSTAT_2_1 passes with 25 steps run. The heating thermostat on 11 still passes
TC_TSTAT_2_2 and Test_TC_TSTAT_2_1 (13 steps); TC_DeviceBasicComposition passes,
TC_DeviceConformance shows only the Operational Credentials commands 0x0C-0x0E.

Light sensor (lux-1, endpoint 15; 17.12.2026):
Test_TC_ILL_2_1 (5 steps, LightSensorType read) and Test_TC_ILL_2_2 (the range; the readings after
covering the sensor need an operator) pass; TC_DeviceBasicComposition passes, TC_DeviceConformance
has only the known Operational Credentials 0x0C-0x0E.

Rerun on 17.12.2026 with the color light (13), the air conditioner (14) and the light sensor (15),
the DUT advertising on eth0 only (`-mdns-iface`): python 22 pass / 2 fail / 1 not applicable (the
same two: TC_DeviceConformance with only Operational Credentials 0x0C-0x0E, TC_OO_2_7 KeySetWrite),
YAML 42/42.
