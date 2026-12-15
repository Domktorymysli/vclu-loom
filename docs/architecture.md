# vclu-loom: architecture (draft for review)

Status: draft, 13.12.2026. Nothing here is decided until the "Open decisions" section is closed.

## Goal

A Matter stack in pure Go, usable as a library: device and bridge side first, controller (commissioner) next. Long-term scope is comparable to matter.js: all common clusters, commissioning over IP and BLE, Thread through an external border router, OTA, groups.

First user: vclu (single binary on Raspberry Pi, from Pi Zero 2 to CM5). Nothing in the library knows about vclu or Grenton.

Non-goals for now: being a certified product, Thread radio inside the library (an OTBR does that), cameras and media streaming.

## Principles

1. **Standard library first.** Allowed: Go stdlib and `golang.org/x/*`. Any other dependency needs a written reason in `docs/decisions/`.
2. **The spec is the source of truth, matter.js is the map.** Each package states which spec chapter it implements and which matter.js module it mirrors. Where they disagree, the spec wins and the difference goes in a comment with the spec section.
3. **Generated, not hand-written, data model.** Cluster IDs, attributes, commands, structs, enums, bitmaps and conformance come from the connectedhomeip `data_model/<version>/` XML through our own generator (the XML is downloaded at generation time, not vendored: it carries a CSA notice; see `docs/public-release.md`).
4. **Deterministic core.** Time, randomness and network are injected. The whole stack runs in tests with a fake clock and an in-memory network, so retransmissions, subscriptions and timeouts are tested without sleeping.
5. **Every parser of network input is fuzzed.** TLV, message headers, certificates, mDNS packets, setup payloads.
6. **Small packages with one job each**, each with its own `AGENTS.md`, so agents can port and review one piece at a time.

## Layers

Bottom to top. A package only imports packages below it.

```
 app        bridge/          controller/          cmd/loom (pair, read, write, invoke)
            ─────────────────────────────────────────────────────────────
 node       node/  endpoint/  behaviors (cluster servers)   client/ (cluster clients)
            ─────────────────────────────────────────────────────────────
 interaction im/  (read, subscribe, write, invoke, timed, report engine)
            ─────────────────────────────────────────────────────────────
 security   securechannel/ (PASE, CASE, status reports)  fabric/ (fabrics, ACL)
            session/  cert/  onboarding/
            ─────────────────────────────────────────────────────────────
 messaging  exchange/ (exchanges, MRP)  message/ (headers, counters, privacy)
            ─────────────────────────────────────────────────────────────
 platform   transport/ (UDP, later TCP, BLE)  mdns/  storage/  clock/  mcrypto/
            ─────────────────────────────────────────────────────────────
 data       tlv/   dm/   model/ (generated)   clusters/ (generated types)
```

### Package list

| Package | Job | Spec | matter.js counterpart |
|---|---|---|---|
| `tlv` | Matter TLV encode/decode, tags, struct mapping | Appendix A | `types/src/tlv` |
| `dm` | Data model value types: `Optional`, `Nullable`, base and derived types with ranges, TLV helpers for generated code | 7.18, 7.19, 10.3 | `types/src/tlv` (schema types) |
| `model` | Generated description of clusters and device types, conformance evaluation | 7, 9, Device Library | `model` |
| `clusters/<name>` | Generated Go types per cluster: attribute IDs, commands, structs, enums, bitmaps | Application Clusters | `types/src/clusters` |
| `mcrypto` | AES-CCM, SPAKE2+, HKDF, PBKDF2, ECDSA signature formats, DRBG wrapper | 3 | `general/src/crypto` |
| `cert` | Matter TLV certificates ↔ X.509 DER, NOC/ICAC/RCAC, DAC/PAI/PAA chain check, CSR | 6 | `protocol/src/certificate` |
| `onboarding` | QR (`MT:` base38) and manual pairing code, Verhoeff | 5.1 | `types/src/schema` (pairing codes) |
| `clock` | Clock interface, real and fake | | `general/src/time` |
| `storage` | Key-value store interface, file and memory implementations | | `general/src/storage` |
| `transport` | UDP over IPv6 and IPv4; later TCP and BLE (BTP) | 4.4, 4.19 | `protocol/src/transport`, `nodejs` |
| `mdns` | DNS-SD responder and browser for `_matter._tcp`, `_matterc._udp`, subtypes | 4.3 | `protocol/src/mdns` |
| `message` | Message and protocol headers, counters, duplicate detection, privacy obfuscation | 4.4–4.6, 4.9 | `protocol/src/codec` |
| `exchange` | Exchange manager, Message Reliability Protocol, protocol dispatch | 4.10–4.12 | `protocol/src/protocol` |
| `session` | Unsecured and secure sessions, session table, resumption | 4.13 | `protocol/src/session` |
| `securechannel` | PASE, CASE (Sigma), status reports, counter sync | 4.13–4.14 | `protocol/src/securechannel` |
| `fabric` | Fabric table, operational IDs, IPK, Access Control evaluation | 6.4, 6.6 | `protocol/src/fabric` |
| `im` | Interaction Model: read, subscribe, write, invoke, timed, chunking, report engine | 8 | `protocol/src/interaction` |
| `node` | Device side: node lifecycle, endpoints, attribute store with versions and change events, persistence | 9 | `node` |
| `behaviors/<name>` | Cluster servers: root (Basic Information, Access Control, Operational Credentials, General Commissioning, Network Commissioning, Group Keys, Admin Commissioning, Descriptor) and application (On/Off, Level, Color, Window Covering, Thermostat, sensors, ...) | 11, Application Clusters | `node/src/behaviors` |
| `bridge` | Aggregator, Bridged Device Basic Information, add/remove devices at runtime, stable endpoint numbers | 9.13 | `node` examples, Matterbridge |
| `client` | Cluster clients for the controller: typed read, write, invoke, subscribe | | `protocol/src/cluster/client` |
| `controller` | Commissioner: discovery, PASE, attestation, CSR, NOC issuing from our own CA, network setup, CASE | 5 | `matter.js` `CommissioningController` |
| `cmd/loomgen` | Generator: XML → `model` and `clusters` | | `codegen` |
| `cmd/loom` | Test tool like chip-tool: pair, read, write, invoke, subscribe | | `nodejs-shell` |

Spec section numbers are from memory and approximate; each package's `AGENTS.md` pins the exact sections of the spec version we target.

## Key design decisions (proposed)

### 1. One event loop per node

matter.js is single-threaded, and Matter state (sessions, exchanges, MRP timers, subscriptions, counters) is tightly linked. Proposal: one goroutine per node owns all protocol state; network reads, timers and application calls arrive as messages to it. No locks inside the protocol layers.

- Plus: no data races by design, porting from matter.js stays close, tests are deterministic with the fake clock.
- Minus: a slow application handler blocks the node. Rule: application callbacks (e.g. "turn the light on") run outside the loop and answer later, which the Interaction Model allows.
- Crypto heavy work (PBKDF2 at commissioning, CASE signatures) can run in a worker and post the result back.

### 2. Application API (device side)

Endpoints are composed from device types; each cluster server is a "behavior" with typed state and command handlers, like matter.js. A bridge in vclu would look like:

```go
n, err := node.New(node.Config{
	Store:         storage.Dir("/var/lib/vclu/matter"),
	VendorID:      0xFFF1, // test vendor until certified
	ProductID:     0x8000,
	Passcode:      20202021,
	Discriminator: 3840,
})
br := bridge.New(n)

lamp := br.Add(bridge.Device{
	Type:     devices.DimmableLight,
	UniqueID: "CLU212345678.DOU0001", // keeps the endpoint number across restarts
	Name:     "Kitchen",
})
lamp.OnOff().HandleOn(func(ctx context.Context) error { return grenton.SwitchOn(...) })
lamp.OnOff().SetOn(true) // state reported from the installation

err = n.Run(ctx)
```

The exact shape is the main thing to settle together before code.

### 3. Data model from connectedhomeip XML

The repository `project-chip/connectedhomeip` publishes the spec as XML per version (`data_model/1.4.2`, `1.5.1`, `1.6.1`, ...). The generator reads it and writes:

- `model`: runtime description (for conformance checks, Descriptor cluster, wildcard reads);
- `clusters/<name>`: Go types and TLV mapping per cluster.

The spec version is a generator flag, so moving to a newer spec is regenerating plus fixing what breaks.

### 4. Cryptography

| Need | Stdlib? | Plan |
|---|---|---|
| SHA-256, HMAC, HKDF, PBKDF2, ECDSA/ECDH P-256, AES | yes (`crypto/hkdf`, `crypto/pbkdf2` since Go 1.24) | use directly |
| AES-CCM (message encryption) | no | own implementation (~150 lines) checked against RFC 3610 / SP 800-38C and spec vectors |
| SPAKE2+ (PASE) | partly: needs P-256 point addition with arbitrary points | `crypto/elliptic` (deprecated but still in stdlib) inside `mcrypto` only |
| X.509 for DAC/PAI/PAA, CSR | yes (`crypto/x509`) | use directly; Matter TLV certificates converted in `cert` |

All of it lives in `mcrypto`; nothing else imports `crypto/elliptic` directly. This package gets a separate security review.

### 5. mDNS shared with the host application

vclu already runs an mDNS responder for HomeKit (`brutella/dnssd`). `mdns` exposes interfaces (`Advertiser`, `Browser`), with our own implementation as default; vclu can plug in a shared one so the host has one responder on port 5353. Matter needs IPv6 link-local and ULA addresses in the answers; in Docker this means host networking.

### 6. Persistence

Behind `storage.Store` (key-value). Persisted: fabrics, NOCs, ACL, message counters (with a safe jump on start), resumption records, attribute values marked persistent, and the bridge map `UniqueID → endpoint number`. Losing the last one breaks rooms and automations in Apple/Google, so it is written before the endpoint is announced.

### 7. Errors

Matter status codes (IM status, secure channel status, cluster-specific status) are typed errors; handlers return them and the IM layer encodes them. Nothing panics on network input.

## Testing

| Level | What | Where |
|---|---|---|
| Unit | Spec and RFC test vectors: TLV examples, CCM, SPAKE2+, certificate conversion (CHIP test certificates), setup codes | every package |
| Fuzz | TLV, message headers, certificates, mDNS, setup payloads | `go test -fuzz`, nightly |
| Contract | Differential checks against connectedhomeip: TLV against its python codec, both directions, with mutation tests proving the check catches bugs | `contract/tlv`, `make contract`, CI |
| Whole stack in memory | Our controller ↔ our device over an in-memory network with fake clock: commissioning, CASE, subscriptions, packet loss, restarts | `internal/stacktest` |
| Interop | Our device ↔ chip-tool and matter.js controller; our controller ↔ connectedhomeip `all-clusters-app`, in Docker | CI on the self-hosted runner |
| Ecosystems | Apple Home, Google Home, Alexa on real phones and hubs | manual checklist per milestone |
| Certification tests | connectedhomeip python cert tests (`TC_*.py`) from the `chip-cert-bins` image against the device, one list per milestone; runner self-tested against `all-clusters-app` | `contract/cert`, local and manual workflow (image is arm64 only); CSA Test Harness before any certification talk |

 The contract to pass is the CSA certification test suite: python tests (`src/python_testing/TC_*.py`) and YAML tests in connectedhomeip, which run against any device that can be commissioned over IP. The official CSA Test Harness (`project-chip/certification-tool`) wraps the same tests and runs on a Raspberry Pi. Each milestone lists the test cases it must pass (`contract/cert/m<N>.txt`), and their number only grows. See `contract/README.md`.

Definition of "works" for a milestone: the interop tests for that milestone pass in CI, plus the manual ecosystem checklist where listed.

## Milestones

| # | Result | Proves |
|---|---|---|
| M0 | Repo, CI, generator, `tlv`, `mcrypto`, `onboarding` with vectors and fuzzing | foundations |
| M1 | chip-tool commissions our device over IP and reads Basic Information | PASE, MRP, commissioning clusters, NOC, CASE, IM read |
| M2 | A dimmable light in Apple Home; survives restart; second admin (Google or Alexa) added | subscriptions, persistence, multi-admin, operational mDNS |
| M3 | Bridge with lights, RGB, covers, thermostat, sensors, plugs in Apple, Google, Alexa | aggregator, dynamic endpoints, ecosystem quirks |
| M4 | vclu uses the bridge behind an experimental switch | integration |
| M5 | Controller commissions devices already on the network (like `matter-server` `network_only`) and controls lights and a vacuum | replaces `matter-server` for vclu-plugins#27 |
| M6 | BLE commissioning (BlueZ), Wi-Fi and Thread credentials through an external OTBR | new devices out of the box |
| later | OTA (BDX), groups, events, ICD, TCP, energy clusters (1.4+), certification readiness | |

## Licensing notes

- vclu-loom is Apache-2.0, like matter.js and connectedhomeip.
- matter.js and connectedhomeip are Apache-2.0. A port that follows their code closely is a derivative work: keep a `NOTICE` crediting them and keep their license text. This is allowed whatever license vclu-loom has.
- The Matter specification can be downloaded from the CSA without membership. The "Matter" name and logo on a product require certification; until then the project says it "implements the Matter specification" and is not certified.

## Open decisions

Decided: license Apache-2.0 (13.12.2026); SPAKE2+ curve math on `crypto/elliptic`, no dependency (13.12.2026).

1. **Name and visibility:** `vclu-loom` (Go package `loom`); the steps before making it public are in `docs/public-release.md`. Avoid "Matter" in the name (CSA trademark).
3. ~~**SPAKE2+ curve math**~~: decided, `crypto/elliptic` (see above).
4. **Target spec version:** generate from 1.4.2 (what ecosystems certified against) or 1.5.1 (what Home Assistant uses)?
5. **Event loop per node** (section 1) or locks per layer?
6. **Application API shape** (section 2).
