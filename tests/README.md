# Testing ghi-dart

Run `./gradlew check` from the repository root for the same baseline as CI.
It requires the [build prerequisites](../README.md), Python 3 and Linux Ghidra.
It needs no Dart SDK, b4a export or downloaded app.

## Choose a test

| What changed | Gradle task | Test code | Inputs |
| --- | --- | --- | --- |
| Extension contents and language dependencies | `verifyExtension` | [Build](../build.gradle) | Built ZIP and language declarations, in `check` |
| SDK class IDs, deferred code and entry offsets | `testSnapshotLayouts` | [Layout checks](offline/SnapshotLayoutTest.java) | Synthetic, in `check` |
| Object facts, PP stability, THR role resolution, layer boundaries and ABI conventions | `testObjectFacts` | [ObjectFactsTest](offline/ObjectFactsTest.java) | Synthetic, in `check` via `test` |
| Image identity, slice offsets, entry roles or invalid ranges | `testCodeIndex` | [CodeIndexTest](offline/CodeIndexTest.java) | Synthetic, in `check` via `test` |
| Analysis lifecycle, dispatch, PP/THR, field access or literals | `integrationTest` | [Task flow](headless/VerifyDartTaskFlow.java), [object chain](headless/VerifyDartObjectChain.java), [x64](headless/VerifyDartX64.java), [pool & THR](headless/VerifyDartPoolAndThr.java), [lifecycle](headless/VerifyDartLifecycle.java) | Synthetic, in `check` |
| Binary and b4a pairing | `verifySamples` | [VerifyB4a](offline/VerifyB4a.java) | Sample directories |
| VM roots or Flutter engine pairing | `engineTest` | [EngineRootsTest](offline/EngineRootsTest.java) | Paired images |
| Mixed CPU/FPU, optional and generic inputs | `argumentsTest` | [Arguments](headless/VerifyDartArguments.java) | Compiled [Dart fixture](fixtures/arguments.dart), stripped |
| Dynamic call arguments and returned fields | `dispatchTest` | [Dispatch](headless/VerifyDartDispatch.java) | Compiled [Dart fixture](fixtures/dispatch.dart), no sidecar |
| Floating return recovery and redefinition counterexamples | `returnsTest` | [Returns](headless/VerifyDartReturns.java) | Compiled [Dart fixture](fixtures/returns.dart), no sidecar |
| Import order, overrides or object rendering | `regressionTest` | [Startup](headless/VerifyDartStartup.java), [export](headless/VerifyExportObjects.java) | Dart fixture, export and RVAs |
| SDK, platform or Shorebird compatibility | `compatibilityTest` | [Startup](headless/VerifyDartStartup.java) | Standalone images |
| Damaged snapshots and fallback boundaries | `tableTest` | [Table recovery](headless/VerifyTableRecovery.java) | Images with independent instruction tables |
| Decompilation quality after a simulated database upgrade | `corpusTest` | [Corpus](headless/VerifyDartCorpus.java), [Upgrade](headless/VerifyDartUpgrade.java) | Compiled [corpus.dart](fixtures/corpus.dart) |

Put parser checks in `offline/`. Gradle compiles them against the extension
and runs them in a JVM. Use `headless/` when the assertion needs a Ghidra
database or the decompiler. Add a failing example and a nearby counterexample
where the analyzer should keep the result unknown. Register the script and
its final success marker in [run.py](run.py).

Headless tests load the ZIP in a disposable profile. An existing installation
must match the build. Use `./gradlew installExtension check` to update it.
Inspect `build/headless/<task>/<case>.log` on failure. A zero exit code alone
does not establish that a script ran to completion.

## Local checks with real inputs

Keep private inputs and manifests in ignored `local/`. Each JSON file below
contains an array of strings. Paths are absolute or relative to the checkout.
Override a manifest with e.g. `-PtableTestInputs=local/other.json`.

### Offline checks

`./gradlew verifySamples -PsamplesDir=samples` checks each subdirectory
containing `b4a.json` against its `libapp.so` or `App`. It verifies file
identity only.

`./gradlew engineTest` reads `local/engineTest.json`. Use the split 3.11.5
and merged 3.13.7 fixtures with distinct snapshot hashes. Each image needs
its matching sibling `libflutter.so`. The test changes root counts in memory,
checks table order and rejects conflicting names and wrong engines.

```json
["local/split/libapp.so", "local/merged/libapp.so"]
```

### Import order and semantics

For `./gradlew regressionTest`, create `local/regressionTest.json` with the
binary, matching export, and hexadecimal RVAs of four functions from
[main.dart](fixtures/main.dart). Example for one Dart 3.13.7 build:

```json
["local/app.so", "local/b4a.json", "make=117070", "use=1170c4", "method=117084", "greet=11705c"]
```

To regenerate, use matching SDK and target-specific gen_snapshot builds. Compile with
`dartaotruntime gen_kernel_aot.dart.snapshot --platform=vm_platform_strong.dill --aot --tfa -o local/main.dill tests/fixtures/main.dart`
using the paths in that SDK. Then run
`gen_snapshot --no-inline-alloc --snapshot_kind=app-aot-elf --elf=local/app.so --save-debugging-info=local/app.debug.so local/main.dill`.
Export the resulting image with b4a. Recheck RVAs against the new export,
using the closure wrapper of Frozen.readSelf for method. Never reuse addresses by SDK version.

The suite checks startup with invalid and valid sidecars, both standalone
sources, both import orders, and a simulated VM-only graph with an export.
It compares the selected object uses and checks field and string rendering,
return-type revocation, and user edits. The VM-only case tests consumption,
not recovery from a corrupted cluster stream.

### Argument recovery across repeated analysis

Compile [arguments.dart](fixtures/arguments.dart) with the kernel command above.
Use `gen_snapshot --snapshot_kind=app-aot-elf --strip --elf=local/args.so local/args.dill`.
Keep the images away from sidecars and list their paths in `local/argumentsTest.json`.
Run `./gradlew argumentsTest`. This test runs Parameter ID and value analysis three
times in the same database and opens a fresh decompiler for each check.
Both calls to `abiMix` use two double registers and two CPU registers. Only
one passes `unit` on the stack. Counting the descriptor, the native calls
must have six and five inputs. The final call uses a runtime receiver.
The test checks which object selects the method without assuming its class.
For generic dispatch, `forward` and `usesResult` must pass the descriptor, two
values, the receiver and one type vector. `forward` and `viaClosure` must
return the actual indirect call output in High P-code. `discard` invokes
the same closure but overwrites its result. Recompile the fixture if any
of those functions are missing. The integration suite also checks a
mismatched closure, descriptor removal and direct ARM64/x64 tail jumps.

### Floating-point results

Compile [returns.dart](fixtures/returns.dart) with the same kernel and stripped
AOT commands as [arguments.dart](fixtures/arguments.dart). List the images in
`local/returnsTest.json` and run `./gradlew returnsTest`. Include ARM64 and x64.
The test follows the result of `readBox` to an eight-byte store in High P-code
and checks redefinitions, integer results and an edited signature on two passes.

### Dynamic calls in native pseudocode

Compile [dispatch.dart](fixtures/dispatch.dart) with the same commands as
above, replacing `main.dart` with `dispatch.dart`. Use `--strip` in place of
`--save-debugging-info=...` and keep each image away from any `b4a.json`.
List the paths in `local/dispatchTest.json` and run `./gradlew dispatchTest`.
The runner reads the ELF or thin Mach-O header. Include both ARM64 and
x64 images. On x64, run both Linux (full pointers) and Android (compressed
pointers) with the same input kernel to exercise both field loads.

In `localNested`, the receiver comes from a field. In `chained`, the
receiver comes from one of two factory calls. Both callers must pass
their second argument to `fetch`, even when the compiler spills it across
`create`. The script checks each site's target set and the native C field
access twice without analyzing the implementations first. For `price` and
`cost`, the floating-point operation must consume the indirect call result.
For `width`, both halves must come from the same call. Rebuild the images
if any of these functions are missing. Inlining or
devirtualization can remove the indirect calls this test needs.

### Object semantics after an upgrade

List compiled ARM64 and x64 [corpus.dart](fixtures/corpus.dart) images in
`local/corpusTest.json`. Keep the Dart names and omit b4a sidecars.
`./gradlew corpusTest` imports each image, verifies L2, simulates an older
database and checks the upgraded program in the native decompiler. Look for
`CORPUS_SUMMARY` in each log. Inspect individual functions before treating
word concatenation as a lost return value.

### SDK and platform compatibility

For `./gradlew compatibilityTest`, put a JSON array of standalone ARM64 or x64 binary
paths in `local/compatibilityTest.json`. Use directories without sidecars.
Include an early format, an obfuscated image, a current unknown-hash image and
Mach-O. Each import must publish the isolate without partial recovery.
For Shorebird, keep a split VM/isolate pair and two merged snapshots in the local matrix. One merged sample should
have the SDK stub count and one a different count. Both observed 3.13.7
variants end with a single 0x80 after dispatch. The startup check reads the
API handles and global pool back from the database. Normal inputs leave unknown
stub roles indexed, even with a matching engine nearby.
A named root must resolve through Code to its function. This test does not run
deployed patches or prove the calling convention of every helper.

### Recovery after corruption

For `./gradlew tableTest`, list standalone images with independent tables in
`local/tableTest.json`. Use a small merged image first, then a split image and
another merged image. The test damages Alloc, Fill or Roots in a temporary
database, cycling through those stages. It checks every expected primary
entry and verifies that its body stays inside the original payload. It also
damages the first image's table to verify that L1 still runs. The original
files are never changed.

## Local release check

With all inputs present, run the full set from the repository root.

```sh
./gradlew installExtension check verifySamples engineTest regressionTest compatibilityTest tableTest \
    corpusTest argumentsTest dispatchTest returnsTest
```

Open CodeBrowser separately to check menu placement, navigation and responsiveness.
