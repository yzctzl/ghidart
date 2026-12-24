# ghidart Source Map

**English** · [简体中文](SOURCE-MAP.zh-CN.md)

When debugging a Dart function that suddenly shows eight or nine parameters even though its name, class, and call target are all right, starting at the symbol importer will send you in circles: names come from declarations, while parameters come from Ghidra analyzing register and stack usage under Dart's ABI.

This map points to the exact entry points for debugging and maintenance, anchored on the [sample Dart fixture](../tests/fixtures/main.dart). If you are new to the codebase, follow [GUIDE.md](GUIDE.md) to locate the field load in `use` and set your first breakpoint there. For conceptual background, see [ANALYSIS.md](ANALYSIS.md).

| Symptom | Where to start |
| --- | --- |
| No Dart language on import, or wrong instruction decoding/P-code | [Loader & language specs](#1-file-wont-open-or-wrong-language) |
| Call lands in wrong function, or alternate entry split into a separate function | [Entries, CFG & boundary publication](#2-missing-function-or-entry-inside-another-function) |
| Snapshot decoding fails, or missing libraries, classes, or object relations | [Snapshot parsing & publication](#3-where-l2-stopped-or-why-decoded-objects-did-not-appear-in-ghidra) |
| Function exists, yet parameters, fields, or pseudocode look wrong | [ABI & value propagation](#4-why-parameters-fields-or-pseudocode-still-look-wrong) |
| Pool slot has an initial value, yet character XREF or C literal is missing | [Pool loads, XREFs & literals](#5-tracing-a-pp-load-to-listing-xrefs-and-pseudocode) |
| Checking build, packaging, tests, or CI release/watch automation | [Build & release entry points](#6-build-install-and-release-entry-points) |

## Check which coordinate system a number belongs to

For `greet`'s Chinese string load, `0x117060`, `0x217060`, `0x5838`, and `0x15ad6` can all appear in the debugger:

```text
Image base 0x100000 + code RVA 0x117060 = 0x217060
Image base 0x100000 + text RVA 0x015ad6 = 0x115ad6
Runtime PP          + pool off 0x005838 = slot holding the string reference
```

| Coordinate | Origin & use | Where converted |
| --- | --- | --- |
| File / stream offset | Bytes in container or Mach-O slice; Fill errors report offsets inside the snapshot data buffer | ELF/Mach-O Loader maps file; L2 locates characters via `dataImageBase + charOffset` |
| RVA | Relative to Ghidra program image base; used by L3 `codeUnits` and L2 before publishing `Code` | `DartAotAnalyzer.applyBoundaries` adds image base; `verifyIdentity` checks bytes at loaded RVA |
| Snapshot `refId` | Per-scope ID (VM, isolate, or deferred unit) identifying objects, `Code`, or declarations | `DartSnapshotAnalyzer.publish` creates scoped records; only records with real bytes/code link to file addresses |
| `PP`/`THR` offset | Member offset in a pool or `Thread` struct answering which slot a load/store hits | `DartSlotViews` publishes overlay navigation anchors by pool or thread offset |

## 1. File won't open or wrong language

Start in [DartElfLoader](../src/main/java/ghidart/importer/DartElfLoader.java) (`findSupportedLoadSpecs`), which recognizes ARM64/x64 ELF images with Dart snapshot markers and delegates mapping to Ghidra's ELF loader; `.opinion` files declare the candidate languages. Mach-O uses Ghidra's native loader where you select the slice and Dart language (`AARCH64:LE:64:dart` or `x86:LE:64:dart`).

[DartTarget](../src/main/java/ghidart/target/DartTarget.java) identifies the active Dart target from Ghidra's language ID and enforces matching architecture and alignment across L1/L2/L3. Language definitions live in:

- [AARCH64.ldefs](../data/languages/AARCH64.ldefs) / [x64dart.ldefs](../data/languages/x64dart.ldefs): language & compiler-spec declarations
- [AARCH64dart.slaspec](../data/languages/AARCH64dart.slaspec) / [x64dart.slaspec](../data/languages/x64dart.slaspec): thin SLEIGH wrappers over official Ghidra processor definitions
- [AARCH64dart.pspec](../data/languages/AARCH64dart.pspec) / generated `x64dart.pspec`: Dart register roles (`PP`, `THR`, `VMSP`, `HBS`, `GDT`, `NULL`, `ARGS`, `CODE_REG`) and disabled generic analyzers
- [AARCH64dart.cspec](../data/languages/AARCH64dart.cspec) / [x64dart.cspec](../data/languages/x64dart.cspec) + [compiler-specs.gradle](../gradle/compiler-specs.gradle): calling conventions, preserved sets, and call/callother fixups

For single-instruction bugs, compare Listing disassembly with `Instruction.getPcode()` first—fix SLEIGH bugs in `.slaspec`, not in value analysis.

## 2. Missing function or entry inside another function

### Where auto-analysis and manual actions converge

Auto-analysis enters [DartStartupAnalyzer](../src/main/java/ghidart/analysis/DartStartupAnalyzer.java) (`added` → `analyzeProgram`). Manual **Dart → Analyze Program…** bypasses the version guard and enters the same `analyzeProgram`:

```text
DartStartupAnalyzer.analyzeProgram
  ├─ DartSnapshotAnalyzer.publishSnapshot   Parse snapshot, record uncovered code regions
  ├─ B4aImportAnalyzer.importSidecar        Locate and import matching b4a.json
  └─ Publication.recoverMissing             Fallback to InstructionsTable or L1 machine recovery
```

Manual single-stage actions in **Dart → Advanced → Program Stages** route through [DartViewsPlugin](../src/main/java/ghidart/listing/DartViewsPlugin.java), [DartAnalysisDialog](../src/main/java/ghidart/listing/DartAnalysisDialog.java), and [DartAnalysisTasks](../src/main/java/ghidart/analysis/DartAnalysisTasks.java). Options come from [DartOptions](../src/main/java/ghidart/analysis/DartOptions.java), and diagnostics route to Console via [DartAnalysisLog](../src/main/java/ghidart/analysis/DartAnalysisLog.java).

### Which class to trace next

| Area | Primary source entry |
| --- | --- |
| L1 machine-code function discovery | [DartFunctionAnalyzer](../src/main/java/ghidart/analysis/DartFunctionAnalyzer.java) (`recover`, `Discovery.run`/`trace`/`resolveSwitches`), [DartSsaValues](../src/main/java/ghidart/analysis/DartSsaValues.java) (`jumpTargets`), and [DartSwitchTables](../src/main/java/ghidart/analysis/DartSwitchTables.java) (`IndirectGotoInstr` `Int32` `TypedData` switch jump tables) |
| L2 snapshot parsing & ranges | [DartSnapshotAnalyzer](../src/main/java/ghidart/snapshot/DartSnapshotAnalyzer.java) (`publishSnapshot`) and [DartInstructionsTable](../src/main/java/ghidart/snapshot/DartInstructionsTable.java) |
| L3 b4a import | [B4aImportAnalyzer](../src/main/java/ghidart/importer/B4aImportAnalyzer.java), [DartCodeIndex](../src/main/java/ghidart/importer/DartCodeIndex.java), [B4aImporter](../src/main/java/ghidart/importer/B4aImporter.java), and [B4aFacts](../src/main/java/ghidart/importer/B4aFacts.java) |
| Publishing function bodies & entries | [DartAotAnalyzer](../src/main/java/ghidart/importer/DartAotAnalyzer.java) (`applyBoundaries`, `disassembleX64SuspendResumes`, `reconcileL1`, `relocateLoaderPlaceholder`) |

`DartAotAnalyzer.applyBoundaries` enforces half-open `CodeUnit` ranges, attaches secondary entry labels without splitting bodies, disassembles x64 post-`await` resume points (`kResumePcDistance == 5`), and protects user-edited functions from silent overwrite.

## 3. Where L2 stopped, or why decoded objects did not appear in Ghidra

Separate stream-decoding failures (look *before* the failing offset) from publication failures (objects already exist in **Dart Records**). See [SNAPSHOT.md](SNAPSHOT.md).

| Issue | Source & checks |
| --- | --- |
| Wrong snapshot start, flags, or format family | [DartSnapshotHeader](../src/main/java/ghidart/snapshot/DartSnapshotHeader.java), [DartVersionProfile](../src/main/java/ghidart/snapshot/DartVersionProfile.java), [DartClassId](../src/main/java/ghidart/snapshot/DartClassId.java), [class-ids.txt](../src/main/resources/ghidart/class-ids.txt) |
| Alloc, Fill, or Roots failure | [DartStream](../src/main/java/ghidart/snapshot/DartStream.java), [DartClusterParser](../src/main/java/ghidart/snapshot/DartClusterParser.java), [snapshot-roots.json](../src/main/resources/ghidart/snapshot-roots.json) |
| Numbered or shifted custom-engine / Shorebird stubs | [DartEngineStubs](../src/main/java/ghidart/snapshot/DartEngineStubs.java) aligns stub tables from a hash-matched sibling engine (`libflutter.so`, `flutter_windows.dll`, or Mach-O `Flutter`/`FlutterMacOS`) when predefined symbol counts shift |
| Standalone deferred loading unit | [DartLoadingUnits](../src/main/java/ghidart/snapshot/DartLoadingUnits.java) chains parent reference tables |
| Wrong library/class namespaces or struct layouts | [DartSnapshotSymbols](../src/main/java/ghidart/snapshot/DartSnapshotSymbols.java), [DartNamespaces](../src/main/java/ghidart/listing/DartNamespaces.java), [DartSnapshotTypes](../src/main/java/ghidart/snapshot/DartSnapshotTypes.java) |
| Object graph, Dart Records & Dart Explorer | [DartObjectGraph](../src/main/java/ghidart/snapshot/DartObjectGraph.java), [DartObjectFacts](../src/main/java/ghidart/snapshot/DartObjectFacts.java), [DartObjectProvider](../src/main/java/ghidart/listing/DartObjectProvider.java), and [DartExplorerProvider](../src/main/java/ghidart/listing/DartExplorerProvider.java) |

When full object decoding fails, `readForPublication` can retain a valid split VM snapshot and `recoverTables` tries standalone [DartInstructionsTable](../src/main/java/ghidart/snapshot/DartInstructionsTable.java) recovery using [DartArm64Entries](../src/main/java/ghidart/analysis/DartArm64Entries.java) / [DartX64Entries](../src/main/java/ghidart/analysis/DartX64Entries.java) to distinguish monomorphic/normal entry offsets before falling back to L1.

## 4. Why parameters, fields, or pseudocode still look wrong

### Parameter counts and stub contracts

- [DartArguments](../src/main/java/ghidart/snapshot/DartArguments.java) reads a stable PP array as an SDK arguments descriptor. [DartArgumentCalls](../src/main/java/ghidart/analysis/DartArgumentCalls.java) checks the caller’s stack stores and the callee’s live entry registers before assigning a call-site prototype. The descriptor counts register arguments across CPU and FPU banks. If the prologue branches before all inputs are read, the analyzer checks the callee after Parameter ID. It can restore a missing stack argument when the count, descriptor register, every inferred input location and the result location agree with the compiler model. Mixed inputs are shown in physical order. A dispatch receiver in the call target’s sources identifies the object used to select a method even if its runtime class is unknown. A scratch CPU write cannot prove an input, and a forwarded input needs no local write. Unmodified input-only prototypes leave return analysis free to inspect the actual targets. Named arguments can vary by call. Inspect physical inputs in the Dart view to match names with values. A two-word stack dispatch followed by a boolean test can expose both arguments without resolving the target.
- If a callback appears to receive only a constant array, compare `viaClosure` and `discard` in [arguments.dart](../tests/fixtures/arguments.dart). The array describes the arguments. `DartArgumentCalls.closure` checks that the object holding the cached entry is also positional argument zero and verifies all outgoing stack stores. Both functions call the closure, but only one returns its result. `ReturnContracts.forwardsWord` looks for a direct caller passing that word straight into another call. An intervening write to the result register invalidates forwarding.
- When a wrapper forwards a result but decompiles as `void`, check the exceptional exits. Ghidra can emit a synthetic return after a throw. Only calls with a confirmed no-return contract are excluded from return inference.
- [DartAbiAnalyzer](../src/main/java/ghidart/analysis/DartAbiAnalyzer.java) (`prepareSelection` / `added`): prepares nearby callees, applies helper contracts, invokes Ghidra's `DecompilerParameterIdCmd`, and recovers managed return storage (`ReturnContracts`).
  For a lost boxed double, start with `recoverFloatingReturns`. Parameter ID can leave an undefined8 in d0 or the low 64 bits of XMM0. Recover the managed double before matching the descriptor layout, which selects its output bank by type. The allocation stub returns a pointer. Trace the stored number back to the expression before allocation.

  For a two-word result, start at `preparePairResults`. The SDK’s `MakePairInstr` places two tagged values in x0/x1 or RAX/RDX. Only `__dart_pair` declares a joined output. A direct caller can copy both results in either order. When separate callers each copy one word, the callee must also forward two distinct inputs through register copies. Otherwise the supposed high word could be an unchanged input. In `(a, b) => (b, a)`, ARM64 can leave a in x1 throughout. The analyzer checks the register copies in a straight-line callee to recover this input when both outputs are a permutation of the first two inputs. This establishes their order but gives no field names.
- [DartStubContracts](../src/main/java/ghidart/analysis/DartStubContracts.java): maps validated snapshot `Code` root/owner identities to calling conventions (allocation returns, `TypeTestingStub`, `AllocateMint`, `ArrayWriteBarrier`, `RangeError`, `NullError`, `LateInitializationError`, `InitStaticField`) without relying on symbol names or hardcoded `THR` offsets.
- [DartThreadCalls](../src/main/java/ghidart/analysis/DartThreadCalls.java), [DartArm64Helpers](../src/main/java/ghidart/analysis/DartArm64Helpers.java), and [DartX64Helpers](../src/main/java/ghidart/analysis/DartX64Helpers.java): recognize stack-overflow guards, x64 `StoreBarrier`/`WriteBarrierWrappers` + `dart_barrier_mask`, `InitSuspendableFunctionStub`/`SuspendStub` caller-frame writes (and x64 `kResumePcDistance == 5` fallthroughs), and shared suspend-return tails.
- [DartLeafCalls](../src/main/java/ghidart/analysis/DartLeafCalls.java) and [DartRegisterLiveness](../src/main/java/ghidart/analysis/DartRegisterLiveness.java): structurally prove inline C-leaf transitions (`EnterCFrame..CallLeaf..LeaveCFrame`, AAPCS64 / SysV / Win64 ELF), enforce C-frame stack-alignment safety, and provide shared all-paths backwards register liveness.
- [DartExceptionHandlers](../src/main/java/ghidart/snapshot/DartExceptionHandlers.java) and [DartExceptionEdges](../src/main/java/ghidart/analysis/DartExceptionEdges.java): decode AOT `PcDescriptors` + `ExceptionHandlers` and expose validated `try`/`catch` control-flow edges to `DartPcodeInjectLibrary.TryEdge`.
- [DartRuntimeCalls](../src/main/java/ghidart/analysis/DartRuntimeCalls.java) and [DartPcodeInjectLibrary](../src/main/java/ghidart/analysis/DartPcodeInjectLibrary.java): model dynamic-arity VM runtime entries, caller-frame observations, proved write-barrier masks, stack-limit checks, C-frame brackets, and `try`/`catch` edges in P-code.

### Field names and object propagation

- [DartValueAnalyzer](../src/main/java/ghidart/analysis/DartValueAnalyzer.java) + [DartObjectIndex](../src/main/java/ghidart/analysis/DartObjectIndex.java): build class/field/dispatch/pool indexes for selected functions.
- [DartObjectUses](../src/main/java/ghidart/analysis/DartObjectUses.java): identifies receiver entry storage (`receiverStorage`), tracks tagged pointers (`kHeapObjectTag = 1`) and compressed-pointer decompression, resolves virtual dispatch receivers/results (`classIds`, `indirectResult`, `dispatchResult`), and publishes native `Tagged_<Class>` shifted-pointer types via [DartTypeContracts](../src/main/java/ghidart/analysis/DartTypeContracts.java) and [DartFunctionFacts](../src/main/java/ghidart/analysis/DartFunctionFacts.java).
- [DartDispatchCalls](../src/main/java/ghidart/analysis/DartDispatchCalls.java): checks candidate inputs and return storage against the compiler spec. CPU and floating-point inputs occupy separate banks. A caller copying both result registers can use a local pair return without changing either implementation. See `price` and `width` in [dispatch.dart](../tests/fixtures/dispatch.dart).
- [DartMemoryShapes](../src/main/java/ghidart/analysis/DartMemoryShapes.java): summarizes observed byte offsets on parameters in L1-only binaries.

### Generic analyzer guards

To prevent stock Ghidra analyzers from stalling or exhausting symbol space on large Dart functions, PSPECs disable stock **Stack** and **Constant Reference** analyzers and replace them with Dart-boundary-filtered wrappers: [DartNativeStackAnalyzer](../src/main/java/ghidart/analysis/DartNativeStackAnalyzer.java) and [DartNativeReferencesAnalyzer](../src/main/java/ghidart/analysis/DartNativeReferencesAnalyzer.java).

## 5. Tracing a PP load to Listing, XREFs, and pseudocode

- [DartOwnedFacts](../src/main/java/ghidart/analysis/DartOwnedFacts.java): single ownership and revocation contract for ghidart-managed PRE comments (`ghidart.preComments.v1`), `CALL_OVERRIDE_UNCONDITIONAL` references (`ghidart.codeCallOverrides.v1`), and user property maps, protecting user edits and non-owned analyzer outputs.
- [DartPoolReferences](../src/main/java/ghidart/analysis/DartPoolReferences.java): scans proved `PP`-relative loads (accounting for `DartTarget.poolTag()`, e.g. `+1` on x64 `R15`), binds them to pool slots and character addresses, and devirtualizes non-patchable `Code` pool calls.
- [DartObjectFacts](../src/main/java/ghidart/snapshot/DartObjectFacts.java) & [DartPoolValues](../src/main/java/ghidart/snapshot/DartPoolValues.java): unified read-only accessor over persisted L2 object facts and CID tables (cached per task), classifying PP slots (Strings, Immediates, Code/Function/Closure, Field/Class/Type, collections, TypedData/TypedDataView, Records, Enums, and const Instances) without relying on mutable EOL comments or display-name prefixes.
- [DartThreadAnalyzer](../src/main/java/ghidart/analysis/DartThreadAnalyzer.java): scans `THR` accesses, proves structural `Thread` roles (persisted independently of symbol names with conflict revocation), and publishes `/Dart/DartThread` and `/Dart/DartStaticFieldTable` structures.
- [DartSlotViews](../src/main/java/ghidart/listing/DartSlotViews.java) & [DartSlotDataType](../src/main/java/ghidart/datatype/DartSlotDataType.java): manage uninitialized `PP`/`THR` overlay models, single-byte navigation anchors, labels, summaries, and `opIndex=0` target `DATA` XREFs.
- [DartStrings](../src/main/java/ghidart/datatype/DartStrings.java), [DartLatin1DataType](../src/main/java/ghidart/datatype/DartLatin1DataType.java), and [DartUtf16DataType](../src/main/java/ghidart/datatype/DartUtf16DataType.java): define explicit-length strings without corrupting unpaired UTF-16 surrogates.
- [DartViewsPlugin](../src/main/java/ghidart/listing/DartViewsPlugin.java), [DartExplorerProvider](../src/main/java/ghidart/listing/DartExplorerProvider.java), & [B4aAnnotationFieldFactory](../src/main/java/ghidart/listing/B4aAnnotationFieldFactory.java): display pool summaries, class/target navigation actions, the Dart Explorer tree, and b4a annotations without polluting C pseudocode.
- [DartConstantPool](../src/main/java/ghidart/analysis/DartConstantPool.java), [DartPcodeInjectLibrary](../src/main/java/ghidart/analysis/DartPcodeInjectLibrary.java) (`PoolValue`), and [DartPcodeUseropLibraryFactory](../src/main/java/ghidart/analysis/DartPcodeUseropLibraryFactory.java): turn proved, non-patchable pool values (Strings, Immediates, and opaque tagged tokens) into decompiler `CPOOLREF` operations while preserving live loads for mutable/patchable slots or unpaired surrogates.
- [DartProgramFacts](../src/main/java/ghidart/snapshot/DartProgramFacts.java): unified script/MCP read API (`inspect`, `poolValues`, `referenceValues`, `records`, `relations`, `find`, `Index.dispatchTarget`, `functionIssues`).

## 6. Build, install, and release entry points

[build.gradle](../build.gradle) loads Ghidra's official `buildExtension.gradle`, compiles SLEIGH wrappers with [sleighArgs.txt](../data/sleighArgs.txt), prepares DWARF/manual assets and compiler specs ([compiler-specs.gradle](../gradle/compiler-specs.gradle)), and strictly whitelists packaged extension files (verified by `verifyExtension`).

See [tests/README.md](../tests/README.md) for the test suite: offline tests ([CodeIndexTest](../tests/offline/CodeIndexTest.java), [SnapshotLayoutTest](../tests/offline/SnapshotLayoutTest.java), [ObjectFactsTest](../tests/offline/ObjectFactsTest.java), [EngineRootsTest](../tests/offline/EngineRootsTest.java)) and headless Ghidra tests launched by [run.py](../tests/run.py) ([VerifyDartX64](../tests/headless/VerifyDartX64.java), [VerifyDartPoolAndThr](../tests/headless/VerifyDartPoolAndThr.java), [VerifyDartLifecycle](../tests/headless/VerifyDartLifecycle.java), [VerifyDartTaskFlow](../tests/headless/VerifyDartTaskFlow.java), [VerifyDartObjectChain](../tests/headless/VerifyDartObjectChain.java), [VerifyTableRecovery](../tests/headless/VerifyTableRecovery.java), [VerifyExportObjects](../tests/headless/VerifyExportObjects.java), [VerifyDartStartup](../tests/headless/VerifyDartStartup.java)).

| Workflow | Entry point |
| --- | --- |
| Build, test, and tag release ZIP | [release.yml](../.github/workflows/release.yml) builds against the validated Ghidra tag in [compatibility.json](../.github/compatibility.json), checks maintenance scripts and unit tests, runs `check buildExtension`, and publishes tag releases |
| Watch Dart stable & Ghidra releases | [upstream-watch.yml](../.github/workflows/upstream-watch.yml) runs [watch-upstream.cjs](../.github/scripts/watch-upstream.cjs) daily to monitor official Dart stable and Ghidra releases, updating open tracking issues in-place and opening new issues for newer releases without reopening closed ones |
| Issue completeness check & labels | [issue-check.yml](../.github/workflows/issue-check.yml), [check-issue.cjs](../.github/scripts/check-issue.cjs), and [labels.yml](../.github/workflows/labels.yml) |
| GitHub Actions updates | [dependabot.yml](../.github/dependabot.yml) |

## 7. Changes that should be discussed first

Discuss changes to the b4a interchange contract, analysis entry points, source precedence, or user-edit retention rules before coding: bring a minimal reproducer, show the current decision point, compare options and trade-offs, and define clear acceptance criteria. For regular bug fixes, include reproducer steps, exact code locations, test results, and any remaining caveats.
