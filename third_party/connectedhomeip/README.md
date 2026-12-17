# connectedhomeip data model XML (fetched, not vendored)

Source: https://github.com/project-chip/connectedhomeip, directory `data_model/1.4.2/`, commit
`3e201930b3019c69194a6cc46f3505584dffdde0` (master, 13.12.2026).

Each XML file carries a Connectivity Standards Alliance copyright notice that does not allow
redistribution, so the files are not in this repository. `data_model/1.4.2.sha256` lists the files
the generator and the tests use (the clusters, the device types `devices/library_test.go` checks
against, and `spec_tag`, `spec_sha`, `scraper_version`) with their sha256. `make data-model` (run by `make gen` and
`make gen-check`) downloads them into `out/chip-data-model/1.4.2/` and fails on any checksum
mismatch. See `docs/public-release.md`.

Update: change `CHIP_COMMIT` (and `DATA_MODEL_VERSION`) in the Makefile, add or change lines in the
checksum list (`shasum -a 256 <path>` over a fetched copy), run `make gen`, commit `clusters/`.

# connectedhomeip python TLV

`python-tlv/matter/tlv/` holds `__init__.py` and `tlvlist.py` from
`src/controller/python/matter/tlv/` (the package was called `chip` before), fetched at the
same commit `3e201930b3019c69194a6cc46f3505584dffdde0`, unchanged, license headers kept.
Pure Python, stdlib only. Used only by the TLV contract check (`contract/tlv`, `make contract`).

Update: refetch both files with the `gh api` command above (path
`src/controller/python/matter/tlv/<file>`), record the SHA, run `make contract`.

# Test-only clusters (not vendored files)

`cmd/loomgen/testdata/unittesting` and `cmd/loomgen/testdata/pyobjects` are hand-written in the
data_model format from connectedhomeip `src/app/zap-templates/zcl/data-model/chip/test-cluster.xml`
and `src/controller/python/tests/test_cluster_objects.py` (same commit), so the official
serialization tests can be ported. `data_model/` has no Unit Testing cluster.

# connectedhomeip crypto test vectors

`crypto-tests/` holds test vector headers from `src/crypto/tests/` at the same commit
`3e201930b3019c69194a6cc46f3505584dffdde0`, unchanged, license headers kept (Apache-2.0).
`mcrypto` reads them at test time (`mcrypto/chipvectors_test.go`), so every case names its
file and line. Not used by the build.

Update: refetch each file with the `gh api` command above (path `src/crypto/tests/<file>`),
record the SHA, run `go test ./mcrypto`.

`crypto-tests/` also holds `TestChipCryptoPAL.cpp` and `DacValidationExplicitVectors.h` from the
same directory and commit, unchanged: `cert` reads the CSR, attestation certificate format and
chain validation arrays from them (`go test ./cert`).

# connectedhomeip credentials tests and test certificates

`credentials-tests/` holds, unchanged with their license headers (Apache-2.0), these files
from `src/credentials/tests/` at commit `3e201930b3019c69194a6cc46f3505584dffdde0`:
`TestChipCert.cpp`, `TestDeviceAttestationCredentials.cpp`, `TestCertificationDeclaration.cpp`,
`CHIPCert_test_vectors.{h,cpp}`, `CHIPCert_error_test_vectors.{h,cpp}`,
`CHIPCert_unit_test_vectors.{h,cpp}` and `CHIPAttCert_test_vectors.{h,cpp}`.
`cert` reads the byte arrays from the `.cpp` files at test time (`cert/chipvectors_test.go`),
so every case names its file and line. Not used by the build.

`credentials/certification-declaration/` holds `credentials/test/certification-declaration/` at
the same commit (the ten test CDs and `Chip-Test-CD-Signing-Cert.pem`; the signing key is left
out), unchanged. `cert` verifies the CDs against the certificate's key.

`credentials/paa-root-certs/` holds the test PAAs `Chip-Test-PAA-FFF1-Cert` and
`Chip-Test-PAA-NoVID-Cert` (`.der`, `.pem`) from `credentials/development/paa-root-certs/`
(identical to the copies in `credentials/test/attestation/`); `cert` uses them as the PAA store.

Update: refetch each file with the `gh api` command above (paths `src/credentials/tests/<file>`
and `credentials/test/...`), record the SHA, run `go test ./cert`.

# connectedhomeip CASE, fabric table and group key tests

`case-tests/` holds, unchanged with their license headers (Apache-2.0), these files at commit
`3e201930b3019c69194a6cc46f3505584dffdde0`:
`src/protocols/secure_channel/tests/TestCASESession.cpp`,
`src/protocols/secure_channel/tests/TestDefaultSessionResumptionStorage.cpp`,
`src/protocols/secure_channel/tests/TestSimpleSessionResumptionStorage.cpp`,
`src/credentials/tests/TestFabricTable.cpp` and `src/credentials/tests/TestGroupDataProvider.cpp`.
`fabric` and `securechannel` read their arrays at test time through `internal/chipvec` (each
case names its file and line) and port their test cases; the certificates and keys come from
`credentials-tests/CHIPCert_test_vectors.cpp`. Not used by the build.

Update: refetch each file with the `gh api` command above, record the SHA, run
`go test ./fabric ./securechannel`.

# connectedhomeip DNS-SD tests

`dnssd-tests/` holds, unchanged with their license headers (Apache-2.0), these files at commit
`3e201930b3019c69194a6cc46f3505584dffdde0`, so the ports in `mdns` can cite file and line:
`src/lib/dnssd/tests/{TestServiceNaming,TestTxtFields,TestActiveResolveAttempts,TestIncrementalResolve}.cpp`,
`src/lib/dnssd/minimal_mdns/tests/{TestQueryReplyFilter,TestResponseSender,TestAdvertiser}.cpp` and
`CheckOnlyServer.h`, `src/lib/dnssd/minimal_mdns/responders/tests/{TestQueryResponder,TestPtrResponder,TestIPResponder}.cpp`,
`src/lib/dnssd/wire/tests/{TestParser,TestQName,TestRecordData,TestRecordWriter}.cpp` and `QNameStrings.h`,
`src/lib/dnssd/wire/records/tests/TestResourceRecord{,IP,Ptr,Srv,Txt}.cpp`. The vectors are
transcribed into the Go tests (they are C string and initializer literals, not byte arrays
`internal/chipvec` can read). Not used by the build.

Update: refetch each file with the `gh api` command above, record the SHA, run `go test ./mdns`.

# connectedhomeip Interaction Model, access control and fail-safe tests

`im-tests/` holds, unchanged with their license headers (Apache-2.0), files from `src/app/tests/`
and `src/access/tests/` at commit `3e201930b3019c69194a6cc46f3505584dffdde0`. Their test cases are
ported by hand (no byte vectors to read): `im`, `access` and `node` cite file and line for each
port. Not used by the build.

Update: refetch each file with the `gh api` command above, record the SHA, re-check the ports.

# connectedhomeip development attestation credentials

`credentials-examples/` holds, unchanged with their license headers (Apache-2.0), from
`src/credentials/examples/` (`DeviceAttestationCredsExample.cpp`, `ExampleDACs.cpp`,
`ExamplePAI.cpp`) and `src/credentials/attestation_verifier/DefaultDeviceAttestationVerifier.cpp`
at commit `3e201930b3019c69194a6cc46f3505584dffdde0`. `devcreds` embeds the 0xFFF1/0x8000
DAC, its key, the PAI and the example CD written from these files (`go test ./devcreds
-update`) and checks them against the files and the CD signing key 001 on every test run.
Development credentials only: they chain to the public test PAA.

# connectedhomeip application cluster tests and certification test plans

`app-cluster-tests/` holds, unchanged with their license headers (Apache-2.0), the unit tests of
the application cluster servers at commit `3e201930b3019c69194a6cc46f3505584dffdde0`:
`src/app/clusters/on-off-server/tests/TestOnOff{,Lighting}Cluster.cpp`,
`src/app/clusters/level-control/tests/TestLevelControl{Base,Lighting,OnOff,Scenes}.cpp` and
`TestLevelControlCommon.h`, `src/app/clusters/identify-server/tests/TestIdentifyCluster.cpp`,
`src/app/clusters/groups-server/tests/TestGroupsCluster.cpp`,
`src/app/clusters/descriptor/tests/TestDescriptorCluster.cpp` and
`src/app/clusters/scenes-server/tests/TestScenesManagementCluster.cpp`, and for the bridge
`src/app/clusters/{bridged-device-basic-information-server/tests/TestBridgedDeviceBasicInformationCluster,
temperature-measurement-server/tests/TestTemperatureMeasurementCluster,
relative-humidity-measurement-server/tests/TestRelativeHumidityMeasurementCluster,
boolean-state-server/tests/TestBooleanStateCluster, occupancy-sensor-server/tests/TestOccupancySensingCluster,
switch-server/tests/TestSwitchCluster}.cpp`,
`src/app/clusters/window-covering-server/tests/TestWindowCoveringCluster.cpp`, and for the thermostat
`src/app/clusters/thermostat-server/tests/{TestThermostatCluster,TestThermostatSetpoints}.cpp` and
`ThermostatTestCommon.h`. `cert-yaml/` holds the
certification test plans `src/app/tests/suites/certification/Test_TC_{OO,LVL,I,G,S,DESC}_*.yaml`,
`Test_TC_WNCV_{2,3,4}_*.yaml` (the server ones) and `Test_TC_TSTAT_2_1.yaml` of the same commit;
`cert-python/` holds the python tests `src/python_testing/TC_TSTAT_2_2.py` and `TC_TSTAT_2_3.py`
and their model `support_modules/tstat_utils.py`. The behaviors (`behaviors/onoff`, ...) port their cases by hand
and cite file and line. Not used by the build.

Fan Control: `src/app/clusters/fan-control-server/tests/TestFanControlCluster.cpp` in
`app-cluster-tests/` and `Test_TC_FAN_2_2.yaml` in `cert-yaml/`, same commit, unchanged
(`behaviors/fancontrol`).

Color Control: `src/app/clusters/color-control-server/tests/TestColorControl{Attributes,Cluster,
Commands,Coupling,Persistence,Scenes}.cpp` in `app-cluster-tests/`, the server YAML plans
`Test_TC_CC_{3_1,3_2,3_3,4_1,4_2,4_3,4_4,5_1,5_2,5_3,6_1,6_2,6_3,8_1}.yaml` in `cert-yaml/` and
`src/python_testing/TC_CC_{2_1,2_2,6_5,10_1}.py` in `cert-python/`, same commit, unchanged
(`behaviors/colorcontrol`). Not the EnhancedHue and ColorLoop plans (`Test_TC_CC_7_*`, `9_*`).

Illuminance Measurement: `src/app/clusters/illuminance-measurement-server/tests/TestIlluminanceMeasurementCluster.cpp`
in `app-cluster-tests/` and `Test_TC_ILL_2_1.yaml`, `Test_TC_ILL_2_2.yaml` in `cert-yaml/`, same commit,
unchanged (`behaviors/measurement`); there are no python ILL tests at that commit.

Update: refetch each file with the `gh api` command above, record the SHA, re-check the ports.
