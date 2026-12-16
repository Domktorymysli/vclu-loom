# Public release

What was checked before making vclu-loom public: third-party material, generated code and CI.

## Third-party material

| Path | Origin | Licence / header | In the repo |
|---|---|---|---|
| `third_party/connectedhomeip/data_model/1.4.2/` (21 cluster and 11 device type XML, `spec_tag`, `spec_sha`, `scraper_version`) | connectedhomeip `data_model/1.4.2` at `3e201930` | Each XML: a 2025 CSA copyright notice, "All rights reserved", internal use only, no publishing or modification | **No.** Removed; `make data-model` downloads them into `out/chip-data-model/1.4.2` and checks `data_model/1.4.2.sha256` |
| `third_party/connectedhomeip/python-tlv/` (2 files) | `src/controller/python/matter/tlv` | Apache-2.0, Project CHIP Authors, Google LLC | Yes |
| `third_party/connectedhomeip/crypto-tests/` (19) | `src/crypto/tests` | Apache-2.0, Project CHIP Authors | Yes |
| `third_party/connectedhomeip/credentials-tests/` (11) | `src/credentials/tests` | Apache-2.0, Project CHIP Authors | Yes |
| `third_party/connectedhomeip/credentials-examples/` (4) | `src/credentials/examples`, `attestation_verifier` | Apache-2.0, Project CHIP Authors | Yes |
| `third_party/connectedhomeip/credentials/` (10 test CDs, the CD signing certificate, 4 test PAA files) | `credentials/test`, `credentials/development` | No header; connectedhomeip repository licence Apache-2.0. Public test credentials | Yes |
| `third_party/connectedhomeip/case-tests/` (5), `dnssd-tests/` (21), `im-tests/` (8), `app-cluster-tests/` (17) | `src/protocols`, `src/credentials`, `src/lib/dnssd`, `src/app`, `src/access` tests | Apache-2.0, Project CHIP Authors (some also Google LLC, Nest Labs) | Yes |
| `third_party/connectedhomeip/cert-yaml/` (18 `Test_TC_*.yaml`) | `src/app/tests/suites/certification` | Apache-2.0, Project CHIP Authors | Yes |
| `devcreds/fff1_8000/` | written from `credentials-examples` (DAC 0xFFF1/0x8000, its key, PAI, CD); public package `devcreds`, documented as test-only | Apache-2.0 (derived), credited in `NOTICE`; public development credentials, not secrets | Yes |
| `cmd/loomgen/testdata/unittesting`, `pyobjects` | hand-written from `test-cluster.xml` and `test_cluster_objects.py` | Apache-2.0 sources, attribution in the file header | Yes |
| `cmd/loomgen/testdata/sample` | invented cluster for the generator tests | ours | Yes |
| `contract/certtests/loom-dut-light.pics`, `loom-dut-bridge.pics` | ours; PICS code names from `ci-pics-values` | Apache-2.0 source | Yes |
| `contract/` scripts and lists (`certtests`, `m1`, `m2*`, `m3-bridge`, `m5`, `m2-ha/ws.py`, `tlv/ref.py`) | ours; they run connectedhomeip tools and images, nothing copied | ours | Yes |
| `controller/testpaa/` (2 test PAA certificates) | connectedhomeip `credentials/test/attestation` | No header; repository licence Apache-2.0. Public test credentials, loaded only with `AllowTestDevices` | Yes |
| `mcrypto/aesct.go` | port of BearSSL `aes_ct64` | MIT, original notice kept in the file and in `NOTICE` | Yes |
| ports following matter.js structure | matter.js | Apache-2.0, credited in `NOTICE` | Yes |
| RFC test vectors in `mcrypto` tests (RFC 6979, 7914, ...) | IETF RFCs | IETF code components, Simplified BSD | Yes |
| `*/testdata/fuzz/` | Go fuzzer corpora | ours | Yes |

No other file in the tree carries a Connectivity Standards Alliance notice
(`git grep 'Connectivity Standards Alliance [(]'` is empty).

### Generated code

`clusters/` is generated from the CSA XML and stays committed. It holds cluster, attribute,
command, event, type and field identifiers, names, data types, defaults, access flags and
conformance expressions, i.e. the facts needed to interoperate; the XML `summary` text is not
copied into comments. The maintainer decided to publish it.

### Specification text

Code and docs cite spec sections by number. A scan of the tree against the Matter 1.6.1 core
specification (runs of 12 or more identical words) found no prose passages; the longest matches are
the hex example certificates and test vectors in `cert`, `mcrypto` and `onboarding` tests. Contributors are asked not to paste spec text (`CONTRIBUTING.md`).

## CI for a public repository

- `ci.yml`: `pull_request` from a fork runs on `ubuntu-latest` (free for public repositories) with
  `permissions: contents: read` and `persist-credentials: false`; pushes to `main`, `workflow_call`
  from `release.yml` and pull requests from branches of this repository run on
  `[self-hosted, loom]`.
- `nightly.yml` (schedule, manual), `release.yml` (tags) and `contract-cert.yml` (manual) stay on
  the self-hosted runner; none of them runs fork code.
- No workflow uses `pull_request_target`; actions are pinned by SHA and updated by Dependabot.
- The self-hosted runner needs `curl` and access to `raw.githubusercontent.com` for
  `make data-model`.

A fork can change `runs-on` in its own copy of `ci.yml`, so the routing above is not enough on its
own: the approval setting below is what keeps fork code off the self-hosted runner.
