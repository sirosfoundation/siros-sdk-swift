# FuzzTargets — the SDK's libFuzzer targets

Coverage-guided fuzzing for the SDK's untrusted-input parsers, following the
[apple/swift-protobuf `FuzzTesting`](https://github.com/apple/swift-protobuf/tree/main/FuzzTesting)
pattern (the canonical Apple-project layout for Swift fuzzing).

## Layout

| Path | What |
| --- | --- |
| `Sources/<Name>/Fuzzer.swift` | One executable target per parser, each declaring `@_cdecl("LLVMFuzzerTestOneInput")` |
| `Corpus/<Name>/` | Checked-in seed corpora (real wire fixtures) + runtime corpus growth (gitignored, CI-carried) |
| `FailCases/<Name>/` | Crash regressions: every input that ever crashed a target gets checked in here and replayed forever by the plain-toolchain regression tests in the main package |
| `Dictionaries/*.dict` | libFuzzer token dictionaries (WMP wire vocabulary, mdoc CBOR keys, DC-API request keys) |

## Building and running

The libFuzzer runtime is **not** in the toolchain Xcode ships — use a
swift.org toolchain on macOS, or any official Linux image/toolchain:

```sh
# macOS (after installing a swift.org toolchain):
xcrun --toolchain swift swift build --package-path FuzzTargets -c debug \
    --sanitize=fuzzer --sanitize=address

# Linux:
swift build --package-path FuzzTargets -c debug --sanitize=fuzzer --sanitize=address
```

Corpus directories are positional arguments; new coverage-increasing
inputs are written back into them (runtime growth is gitignored; the
committed seed corpora stay tracked — add deliberate new seeds with
`git add -f`):

```sh
.build/debug/WmpCodecFuzzer -max_total_time=60 \
    -dict=FuzzTargets/Dictionaries/wmp-json.dict \
    Corpus/WmpCodecFuzzer
```

Crash inputs land next to the binary as `crash-*` files (or wherever
`-artifact_prefix` points). After triaging a finding:

1. Fix the parser bug.
2. Copy the crash input into `FailCases/<Name>/` (git-tracked; mark binary in
   `.gitattributes`).
3. The regression tests in the main package
   (`Tests/*/FuzzRegressionTests.swift`) replay every fail case on the stock
   toolchain in the normal `swift test` run — the finding can never regress
   silently again.

## The property under test

Every harness feeds its parser raw bytes and asserts, by construction, that
the parser either succeeds or **throws a typed error** — its documented
failure channel. Anything that instead traps (`preconditionFailure`, force
unwrap, array out-of-bounds), signals (SEGV/ASan), or hangs is a finding:
libFuzzer records the input and exits nonzero.

## CI

`.github/workflows/fuzz.yml` builds these targets with a swift.org toolchain
on macOS and runs the platform-independent SirosCredentials/SirosTransport
harnesses in a second native Linux lane: a short smoke on `main`, the
**extended per-release hunt on every `v*` tag**, and a nightly soak — corpus
carried between runs via the cache action, findings uploaded as artifacts. The
design and the full program plan: `docs/testing/TEST-STRATEGY.md`.
