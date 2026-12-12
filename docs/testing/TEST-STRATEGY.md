# SDK test strategy — exhaustive automated testing + per-release fuzzing

Status: wave 1 in review (this PR). The program's full scope is tracked in
the linked issue; this document is the design and the platform research
behind it. It mirrors the Kotlin SDK's strategy
(`siros-sdk-kotlin/docs/testing/TEST-STRATEGY.md`) — the harness properties
are deliberately identical cross-platform.

## Where we are today

The XCTest backbone is strong: ~2,300 test methods across 7 SPM test
targets, with verbatim cross-repo vectors (privatedata-spec with
SHA256SUMS pinning, go-jose cross-implementation JWE vectors, WMP vectors),
one XCUITest file for the sample app, an iOS-simulator CI job that actually
boots a simulator, and a 25% coverage gate. Structural gaps before this
program:

1. **No fuzzing at all** — the only fuzzing in-repo is an ad-hoc
   deterministic-PRNG loop in `TokenStatusListTests` (an in-file LCG). No
   coverage guidance, no corpus, no per-release budget, nothing CI-wired.
2. **Release tags are barely tested** — `release.yml` runs `swift test`, but
   nothing fuzzes or UI-tests the exact bits we ship.
3. **Simulator coverage is one device** — the first `iPhone` found on the
   runner; no OS-version matrix, no iPad, and 7 permanent `-skip-testing:`
   entries silently narrow the matrix (issue #213 fixture drift, task #240
   Secure Enclave skips).
4. **Sample-app UI coverage is 1 file / 5 tests** (gesture arbitration
   only); `screenshot-tests.yml` is a disabled stub with no snapshot
   dependency at all.

## What the platform affords (2026 state)

### Swift fuzzing: libFuzzer + the swift.org toolchain

Apple ships no first-party Swift fuzzer (Swift Testing covers unit/exit
testing; WWDC25 added exit tests, not fuzzing). The canonical Apple-project
pattern for coverage-guided fuzzing is **apple/swift-protobuf's
`FuzzTesting` package**: a subpackage of libFuzzer executables
(`@_cdecl("LLVMFuzzerTestOneInput")`), built with
`--sanitize=fuzzer --sanitize=address`, a checked-in `FailCases/` directory
replayed as plain unit tests, and token dictionaries steering JSON/structure
mutations. Key constraints (verified against protobuf/grpc-swift/SwiftTerm):

- The libFuzzer runtime is **not in the toolchain Xcode ships** — macOS
  needs a swift.org toolchain (`xcrun --toolchain swift swift build ...`);
  Linux toolchains ship it (`swift build --sanitize=fuzzer`).
- ASan pairs with the fuzzer runtime and finds what plain crashes miss.
- Corpus directories are positional arguments; `-artifact_prefix` captures
  crash inputs; dictionaries (`-dict=`) steer mutations toward the protocol
  vocabulary.
- Alternatives evaluated: `PropertyTestingKit` (DoorDash — coverage-guided,
  swift-testing-native, no custom toolchain, but alpha-stage),
  `swift-property-based` (property-based, not coverage-guided),
  `FuzzCheck`/`Exhaust` (experimental). The libFuzzer pattern wins on
  maturity + Apple precedent; PropertyTestingKit is the revisit-if option.

### The unit tier: Swift Testing (incremental)

Swift Testing (`@Test`/`#expect`, exit tests) is where Apple is taking the
unit tier; this repo has exactly 1 Swift Testing file. No big-bang
migration: new tests (including all files in this program) may use Swift
Testing; existing XCTest files stay put. The regression-replay tests in
this PR stay XCTest to match their neighbors.

### Simulator/device matrix

- `xcodebuild test -destination 'platform=iOS Simulator,name=...'` with
  multiple OS runtimes on the macos-26 runner is the matrix mechanism; the
  repo already boots one simulator (correctly a *concrete* destination —
  see the x86_64 comment in swift.yml).
- Expanding: an OS-version matrix (iOS 18 + latest), an iPad entry, and
  clearing the 7 permanent skips (fix the #213 fixture drift; the Secure
  Enclave skip stays until Xcode 26.4, task #240).
- **On-device**: no free CI iOS device farm exists. Firebase Test Lab iOS
  (xctestrun) and AWS Device Farm are the paid options; TestFlight + a
  manual smoke lane remains the pragmatic per-release device check for the
  sample app.

### Snapshot testing

`pointfreeco/swift-snapshot-testing` is the standard (and what the disabled
`screenshot-tests.yml` stub already documents): per-screen goldens diffed
in PRs, recorded on demand. Wave 3.

## The fuzzing program (this PR: wave 1)

`FuzzTargets/` — a subpackage of 8 libFuzzer executables following the
apple/swift-protobuf pattern:

| Target | Target parser | Why |
| --- | --- | --- |
| `MdocQrEngagementFuzzer` | `MdocQrEngagement.parse` | verifier-side ingestion of an untrusted QR string; also exercises the internal `StrictCBOR` reader through its only production entry point |
| `MdocNfcHandoverFuzzer` | `MdocNfcHandoverParser.parse` | raw NDEF bytes off an NFC tag; also `StrictCBOR` + the NDEF walk |
| `MdocCborFuzzer` | `MdocCbor.parseStoredCredential` | holder-side ingestion of issuer credential bytes |
| `StrictJsonFuzzer` | `StrictJSON.parse` | the duplicate-key/trailing-content/depth-rejecting parser behind transaction-data consent |
| `DeviceRequestParserFuzzer` | `DeviceRequestParser.parse` | holder-side ingestion of reader requests (proximity) |
| `WmpCodecFuzzer` | `WmpCodec.decode*` | WMP wire bytes off the network (all three decode paths per input) |
| `SseEventParserFuzzer` | `SseEventParser.feed(line:)` | the incremental `text/event-stream` parser (SSE data can carry secrets) |
| `DCAPIRequestParserFuzzer` | `DCAPIRequestParser.parse` | the merchant/verifier DC-API request incl. signed JWS/JAR variants — the hottest untrusted-input surface in the wallet |

Property (uniform): every input either parses or is refused by the parser's
**documented typed error channel**. A trap (precondition failure, force
unwrap, array OOB), a signal, or an ASan hit crashes the process and is a
finding. This is the fail-closed discipline the SDK documents, made
executable — identical in shape to the Kotlin twin's Jazzer harnesses.

Seeds are real wire fixtures: the official ISO 18013-5 Annex D.33
DeviceEngagement (QR + NFC-wrapped), the captured real `DeviceRequest`
(shared with the Kotlin twin), the DC-API unsigned request shape from
`SirosWalletDCAPITests`, WMP vector message shapes, and strict-JSON
edge shapes. Dictionaries carry the WMP method namespace, the mdoc CBOR
map keys, and the DC-API request keys.

**Regression discipline** (what makes findings stick): the
`FuzzRegressionTests` in each test target replay every
`FuzzTargets/FailCases/<Name>/` file through its parser on the **stock
toolchain inside the normal `swift test` run** — zero extra CI machinery, a
checked-in crash can never regress silently. `fuzz.yml` builds the
executables with a swift.org toolchain: 30s smoke on main pushes, **the
extended 15m-per-target hunt on every release tag `v*`**, and the same
budget nightly; corpus carried between runs via the cache action;
findings uploaded as artifacts and committed into `FailCases/` after
triage.

## Waves

- **Wave 1 (this PR)**: the 8 targets + dictionaries + seeds + regression
  replay + `fuzz.yml` + this strategy.
- **Wave 2**: JWE credential-response decryption (`CredentialResponseJwe` —
  it has go-jose cross-impl vectors already) and `MdocCose` verification
  harnesses; a Linux fuzz lane for the Linux-green targets (SirosCredentials/
  SirosTransport — the Linux toolchain ships libFuzzer natively, no
  toolchain dance, cheaper minutes).
- **Wave 3**: expand the sample-app XCUITests beyond gesture arbitration
  (login, issuance, presentation consent, QR flow); OS-version simulator
  matrix; snapshot testing (retiring the stub).
- **Wave 4**: clear the 7 permanent `-skip-testing` entries (issue #213
  fixture drift); per-module coverage gates toward the 70% target;
  Swift Testing adoption for new tests.
- **Wave 5**: per-release device tier (TestFlight smoke lane or a paid
  farm); mutation-testing evaluation.

## Notes and guardrails

- The regression replay is hermetic (checked-in files, no network, no
  simulator) — CONTRIBUTING's "no tests that depend on external/shared
  environments" holds by construction.
- Live fuzzing never blocks a PR: it runs as a separate non-gating smoke;
  the replay inside `swift test` is the gate.
- The FuzzTargets package builds against the same package graph the macOS
  host job already builds (the FFI-backed targets are platform-conditioned
  and compile out on macOS) — verified by CI green.
- Cross-repo boundary: UniFFI-backed surfaces (`siros-wscd-manager`, the
  MLS engine, the BBS proof system) are Rust — their fuzz targets belong to
  the Rust repos' `cargo-fuzz` programs, noted in the linked issue.
