# ghidart: Architecture and Implementation of a Dart AOT Reverse-Engineering Plugin for Ghidra

**English** · [简体中文](ARTICLE.zh-CN.md)

Standard native Android `.so` reverse engineering follows a familiar routine: search strings, follow XREFs, hit F5, and read parameters and struct offsets. Try that on Flutter's `libapp.so` and everything breaks down—strings exist in the file with zero XREFs; disassembly of the calling function never mentions the string address; and the decompiler hallucinates seven or eight parameters, baffling pointer arithmetic for stack accesses, and raw `*(uint *)(x0 + 7)` field loads.

Look at the simplest function in [tests/fixtures/main.dart](../tests/fixtures/main.dart):

```dart
@pragma('vm:never-inline')
String greet(bool flag) => flag ? '你好 Dart' : 'Hello Dart';
```

Compiled to ARM64 AOT on Dart 3.13.7, the entire function is five instructions (RVAs relative to image base):

```asm
11705c  tbnz  w1, #4, 0x117068
117060  ldr   x0, [x27, #0x5838]
117064  b     0x11706c
117068  ldr   x0, [x27, #0x5840]
11706c  ret
```

In the file, `'你好 Dart'` begins at `0x15ad6` and `'Hello Dart'` at `0x164c1` (`0x9eb` bytes apart), yet the two load offsets differ by only `8` bytes (`0x5838` and `0x5840`). `x27` (`R15` on x64) is Dart's ObjectPool register (`PP`): the adjacent slots hold runtime object pointers reconstructed when the Dart VM deserializes the snapshot—not the string bytes themselves.

Turning a Dart AOT binary into clean native pseudocode is not a matter of "decoding the snapshot and pasting comments onto disassembly." From container loading, instruction semantics, function boundaries, snapshot object graphs, calling conventions, runtime stub side effects, and SSA value propagation to feeding types and literals back into the decompiler, dropping any single link derails every downstream stage.

Below is the complete six-stage pipeline that powers **ghidart**—why it is designed this way, what breaks under naive approaches, and how every stage interlocks into one closed loop.

---

## 1. Design Choices: Why Ghidra over IDA? Why not just Blutter?

### Why Ghidra instead of IDA Pro?

Dart AOT diverges sharply from standard C/C++ ABIs: on ARM64, managed code uses `x15` (`VMSP`) instead of hardware `sp`, reserves `x21` (`GDT`), `x22` (`NULL`), `x26` (`THR`), `x27` (`PP`), and `x28` (`HBS`) as permanent VM globals, and mixes regular Dart calls, `TypeTestingStub`s, C++ `RuntimeEntry` transitions, and `NativeCallInstr` wrappers inside the same binary (with analogous conventions on x64 using `R14` for `THR`, `R15` for `PP`, `R10` for `ARGS`, and `R12` for `CODE_REG`).

If you only want comments next to disassembly, IDA scripting is fast. Once you want the **decompiler itself** to treat `x15` as the stack pointer, strip VM globals from parameter lists, inline dynamic-arity runtime stub effects, and fold proved pool loads into C string literals before generating pseudocode, Ghidra offers three decisive advantages:

1. **Inheritable language & compiler specs (SLEIGH / `.pspec` / `.cspec`)**: `@include` official AArch64/x86-64 processor specs to derive `AARCH64:LE:64:dart` and `x86:LE:64:dart`, cleanly declaring Dart stack pointers, global registers, calling conventions, and targeted P-code specializations before decompilation.
2. **Open-source decompiler with native injection hooks**: `PcodeInjectLibrary` (`callfixup` / `callotherfixup`) and native `ConstantPool` (`CPOOLREF`) let you inspect exact optimizer behavior instead of guessing at black-box microcode heuristics.
3. **Free & headless CI regression**: Dart SDK changes snapshot and object layouts every few months; `analyzeHeadless` lets Gradle run end-to-end decompiler regressions across dozens of Dart versions automatically.

The trade-off is real too: Ghidra's stock **Stack** and **Constant Reference** analyzers stall or exhaust symbol space on huge Dart functions, so ghidart explicitly isolates Dart code behind boundary-aware native wrappers and schedules heavy analysis on demand.

### How ghidart differs from Blutter

Blutter checks out and compiles the exact Dart SDK C++ commit matching `snapshot_hash`, reusing the Dart VM's own deserializer and headers to emit disassembly annotations and IDA/Frida scripts. On standard un-obfuscated builds, Blutter shines—especially for exact SDK `Thread` field names and inline text IL.

Its constraints are structural: tight coupling to building matching C++ Dart SDK toolchains (fragile on brand-new releases, obscure point versions, or modified engines like Shorebird), diminished readability on obfuscated binaries when the decompiler still assumes C ABI, and static text comments that never enter decompiler SSA.

ghidart takes a complementary approach: **zero Dart SDK build dependency**, combining custom Dart language/ABI specs, pure-Java heuristic snapshot decoding, boundary reconciliation, and on-demand SSA object propagation directly inside Ghidra—with graceful fallback when snapshots fail—while keeping **L3 (`b4a.json` import)** so L2 and L3 can combine whenever an export is available.

| Dimension | Blutter | ghidart |
| --- | --- | --- |
| Runtime dependency | Compiles matching C++ Dart SDK per version | Single Ghidra extension ZIP, no Dart SDK |
| Unknown hash / new SDK / Shorebird | Tied to exact SDK commit | Multi-profile heuristic validation + structural root anchors + multi-tier fallback |
| Output | Assembly text IL + symbol scripts; C-ABI decompilation | Native decompiler output: Dart stack, accurate params, cross-function fields & string literals |
| Obfuscated binaries | Text comments lose clarity without names | Object graph, dispatch table, cross-function types & pool XREFs stay effective |
| `Thread` field names & text IL | **Stronger**: directly from SDK headers | Snapshot alone lacks `Thread` names (`thr_offset_48`), supplemented when `b4a.json` is present |
| Architecture coverage | Mature ecosystem | Experimental, targeting ARM64 & x64 (ELF & Mach-O) |

---

## 2. The Six-Stage Pipeline

Every stage in ghidart produces invariants required by the next:

```text
[1. Container Loading & Language Foundation]
   DartElfLoader / native Mach-O → AARCH64:LE:64:dart (+ dart-r23) / x86:LE:64:dart
   SLEIGH / PSPEC / CSPEC: Dart stack, VM globals, calling conventions, P-code hooks
   DartNativeStack / DartNativeReferences isolate Dart code from stock analyzers
                                      │
                                      ▼
[2. Multi-Source Metadata Recovery & Graceful Fallback]  (DartStartupAnalyzer)
   L2 heuristic snapshot parser (25 profiles + semantic digest + Shorebird + deferred units)
   L3 b4a.json merge (SHA-256 + loaded RVA byte checks; presentation/layout only, never P-code)
   Fallback chain on L2 failure: retain valid VM snapshot → standalone InstructionsTable → L1
                                      │
                                      ▼
[3. Boundary Reconciliation, Object Graph & Lightweight Global Scan]
   DartAotAnalyzer.applyBoundaries unifies multi-entry functions & protects user edits
   DartObjectGraph stores logical relations in non-loaded OTHER space (clean native XREFs)
   DartSnapshotSymbols / DartSnapshotTypes publish namespaces & native structs (DartTagged32/64)
   DartPoolReferences + DartSlotViews scan global PP/THR → explicit-length strings & code XREFs
                                      │
                                      ▼
[4. On-Demand Call Neighborhood & Physical ABI / Helper Recovery]  (Analyze Functions…)
   localCallGraph expands up to 2 hops / 128 functions / 30s budget
   Pre-ParamID contracts: DartStubContracts + DartArm64Helpers/DartX64Helpers + DartRuntimeCalls
   Dynamic injection: DartPcodeInjectLibrary (RuntimeStub, CallerFrame, BarrierMask)
   Official DecompilerParameterIdCmd + managed return recovery (+ optional L1 DartMemoryShapes)
                                      │
                                      ▼
[5. SSA Evaluation, Cross-Function Object Flow & Decompiler Feedback]
   DartSsaValues (PP / GDT / THR tables / up to 8 branch alternatives)
   DartValueAnalyzer captures Use/ValueFlow/CallInput/ReturnValue (with contract checks)
   DartObjectUses propagates pool instances, allocators, proved receivers & compressed pointers
   Feedback: DartConstantPool → CPOOLREF literals | DartTypeContracts → shifted pointers
                                      │
                                      ▼
[6. Layered Presentation & Unified Script / MCP API]
   Native Decompiler (literals + ADJ->field) │ Listing-only Dart Analysis column
   Paginated Dart Records browser            │ DartProgramFacts (scripts / MCP share same DB)
```

---

## 3. Stage 1: Container Loading, Language Specs & Analyzer Isolation

[DartElfLoader.java](../src/main/java/ghidart/importer/DartElfLoader.java) extends Ghidra's official `ElfLoader` rather than reimplementing ELF parsing. It verifies symbol tables for split (4 symbols), merged (2 symbols), or deferred-unit (2 symbols) layouts, resolves the snapshot data file offset via `PT_LOAD`, and validates magic `0xf5 0xf5 0xdc 0xdc` before matching `.opinion` rules. Mach-O uses Ghidra's native loader with manual slice and Dart language selection.

In `.pspec` / `.cspec` / `.slaspec` (plus generated compiler models in [compiler-specs.gradle](../gradle/compiler-specs.gradle)):

- **Managed stack & globals**: ARM64 sets `<stackpointer>` to `x15` (`VMSP`) and marks `GDT`/`NULL`/`THR`/`PP`/`HBS` global (aliasing `NULL_LO`/`NULL_HI` to eliminate `uRegister000040b4`). x64 marks `R14` (`THR`) and `R15` (`PP`) global, aliases `R10` (`ARGS`) and `R12` (`CODE_REG`), and generates per-register write-barrier and stub models.
- **Minimal SLEIGH specializations**:
  - ARM64: unconditional `b.al` → `goto` (preventing false fallthrough edges); explicit 32-bit sign-extension + arithmetic shift for `sbfx xD, xN, #1, #31`; trailing `dart_pool_value` identity userop on 64-bit `ldr`.
  - x64: trailing `dart_pool_value` on `MOV Reg64, [R15+...]`; `dart_barrier_mask` on `AND R11D, [R14+...]` to expose Dart's `<= 0x3f` write-barrier mask invariant only at proved 5-instruction `StoreBarrier` sequences, eliminating `extraout_R11` and `CONCAT71`.
- **Analyzer isolation**: Stock **Stack** and **Constant Reference** analyzers are disabled in PSPEC and replaced by [DartNativeStackAnalyzer](../src/main/java/ghidart/analysis/DartNativeStackAnalyzer.java) and [DartNativeReferencesAnalyzer](../src/main/java/ghidart/analysis/DartNativeReferencesAnalyzer.java), forwarding only non-Dart functions.

---

## 4. Stage 2: Heuristic Snapshot Decoding, Shorebird & Three-Tier Fallback

[DartStartupAnalyzer.java](../src/main/java/ghidart/analysis/DartStartupAnalyzer.java) runs L2 first, merges optional L3 (`b4a.json` after SHA-256 and loaded RVA verification), and then fills any uncovered code regions via standalone `InstructionsTable` or L1 machine-code recovery.

### Why unknown hashes don't cause silent misparsing

Without compiling Dart SDKs across 2.10–3.14+, the hard problem isn't reaching EOF—it is preventing a wrong profile from accidentally reaching EOF with shifted `refId`s. [DartSnapshotAnalyzer](../src/main/java/ghidart/snapshot/DartSnapshotAnalyzer.java) and [DartVersionProfile](../src/main/java/ghidart/snapshot/DartVersionProfile.java) solve this with:

1. **Envelope sniffing**: Read magic, stream length, `aotKind`, `snapshotHash`, and `featureFlags` (taking arch & compressed-pointer flags directly from the binary).
2. **25 declarative profiles**: A known `snapshotHash` only prioritizes its candidate first—never bypasses validation.
3. **End-to-end rigid validation**: Split `numBaseObjects == vm.numObjects`, exact Alloc object count, redundant Alloc/Fill array-length checks, exact Roots cursor exhaustion (`remaining() == 0`), `global_object_pool` CID verification, aligned in-bounds `InstructionsTable` PCs, and entry containment within payloads.
4. **Semantic digest arbitration**: On unknown hashes, all passing candidates hash their full semantic output (objects, instructions table, `CodeUnit`s, layouts, field storages). Unanimous digests are accepted; conflicting interpretations throw `ambiguous AOT layouts` rather than publishing corrupted names.

### Shorebird & deferred loading units

Modified engines such as **Shorebird** can add/remove VM stubs or predefined symbols (and Dart 3.13.7 merged Shorebird snapshots append an extra `0x80` zero byte after the dispatch table). [DartClusterParser](../src/main/java/ghidart/snapshot/DartClusterParser.java) and [DartEngineStubs](../src/main/java/ghidart/snapshot/DartEngineStubs.java) handle this structurally without fragile index tables:

- End of predefined symbols is anchored by the 256 contiguous single-byte strings (`0x00`–`0xFF`).
- Merged stub tables terminate at the `(true_obj, false_obj, null_obj)` API handles and cross-check order against Fill's `LazyCompile` and `UnknownDartCode` anchors.
- Only when predefined symbol counts shift does `DartEngineStubs` inspect a hash-matched sibling `libflutter.so` for its `StubNames` table.
- Deferred loading units (`libapp.so-2.part.so`) chain parent reference tables via [DartLoadingUnits](../src/main/java/ghidart/snapshot/DartLoadingUnits.java).

### Three-tier fallback

When an unrecognized cluster halts Fill, ghidart never guesses past unknown record sizes. Instead it: (1) retains an intact split VM snapshot, (2) bypasses the object stream via the header's standalone `InstructionsTable` pointer plus [DartArm64Entries](../src/main/java/ghidart/analysis/DartArm64Entries.java) / [DartX64Entries](../src/main/java/ghidart/analysis/DartX64Entries.java), and (3) falls back to snapshot-free L1 machine-code recovery in [DartFunctionAnalyzer](../src/main/java/ghidart/analysis/DartFunctionAnalyzer.java).

---

## 5. Stage 3: Boundaries, Isolated Object Graph & Global PP/THR Scan

- **Unified boundaries ([DartAotAnalyzer](../src/main/java/ghidart/importer/DartAotAnalyzer.java))**: Normal, `unchecked`, `monomorphic`, and exception entries share one function body rather than fracturing CFG; on x64, `disassembleX64SuspendResumes` also disassembles post-`await` resume points past Dart's 5-byte suspend epilogue (`kResumePcDistance == 5`) and links fallthroughs cleanly. User-edited functions are preserved, and substantial body changes invalidate stale SSA facts.
- **Isolated object graph ([DartObjectGraph](../src/main/java/ghidart/snapshot/DartObjectGraph.java))**: Serialized object identities live in non-loaded `OTHER` blocks with a private bidirectional index for **Dart Records**, keeping native XREFs strictly for real code/data accesses.
- **Native class layouts ([DartSnapshotTypes](../src/main/java/ghidart/snapshot/DartSnapshotTypes.java))**: Publishes `/Dart/L2` structs using `DartTagged32`/`DartTagged64` integer typedefs so tagged Smi/compressed slots aren't misread as raw C pointers.
- **Lightweight global scan ([DartPoolReferences](../src/main/java/ghidart/analysis/DartPoolReferences.java) + [DartSlotViews](../src/main/java/ghidart/listing/DartSlotViews.java))**: Tracks `PP`-relative loads (including x64's `+1` tagged `R15` and ARM64 split add/ldr pairs) to define explicit-length strings ([DartLatin1DataType](../src/main/java/ghidart/datatype/DartLatin1DataType.java) / [DartUtf16DataType](../src/main/java/ghidart/datatype/DartUtf16DataType.java)) and code-to-character XREFs without decompiling the entire binary. Uninitialized `DartSlots_PP`/`DartSlots_THR` overlays provide `??` navigation anchors without fabricating memory bytes.

---

## 6. Stage 4: On-Demand Neighborhood & ABI / Helper Recovery

When you run **Dart → Analyze Functions…**, [DartAbiAnalyzer](../src/main/java/ghidart/analysis/DartAbiAnalyzer.java) prepares a bounded call neighborhood (up to 2 hops, 128 functions, 30s budget) bottom-up. Before running Ghidra's `DecompilerParameterIdCmd`, three contract passes run:

1. **Snapshot-backed stub contracts ([DartStubContracts](../src/main/java/ghidart/analysis/DartStubContracts.java))**: Maps proved `Code` roots and `Type` owners to exact contracts (`__dart_type_test`, `AllocateMint`, `ArrayWriteBarrier`, `RangeError`, `NullError`, `LateInitializationError`, `InitStaticField`, and allocator returns).
2. **Machine-code helpers ([DartArm64Helpers](../src/main/java/ghidart/analysis/DartArm64Helpers.java) & [DartX64Helpers](../src/main/java/ghidart/analysis/DartX64Helpers.java))**: Recognizes stack-overflow guards, write barriers (`WriteBarrierWrappers`), `InitSuspendableFunctionStub`/`SuspendStub` caller-frame writes (attaching `dart_caller_frame_effect` callfixup and x64 resume fallthroughs), and shared suspend-return tails.
3. **Runtime & native transitions ([DartRuntimeCalls](../src/main/java/ghidart/analysis/DartRuntimeCalls.java) + [DartPcodeInjectLibrary](../src/main/java/ghidart/analysis/DartPcodeInjectLibrary.java))**: Proves `NativeArguments` stack objects and inlines linear `RuntimeStub` P-code into prepared call sites using isolated temporary varnodes.

Only after call sites have sound contracts does `DecompilerParameterIdCmd` run, followed by bounded managed return recovery and optional L1 [DartMemoryShapes](../src/main/java/ghidart/analysis/DartMemoryShapes.java).

---

## 7. Stage 5: SSA Value Flow, Constant Pool Literals & Object Types

With clean SSA graphs in hand:

- **[DartSsaValues](../src/main/java/ghidart/analysis/DartSsaValues.java)** evaluates `PP`, `GDT` (`4096 + offset / 8` scoped via [DartDispatchTable](../src/main/java/ghidart/snapshot/DartDispatchTable.java)), two-level `THR` tables, and bounded branch merges (≤ 8 alternatives).
- **[DartConstantPool](../src/main/java/ghidart/analysis/DartConstantPool.java)** applies four gates before turning a pool load into a C literal via `CPOOLREF`: unique proved pool slot, `TAGGED` and non-patchable (`stable`), unique file-backed character bytes, and no embedded NULs or unpaired UTF-16 surrogates (which Ghidra's CPOOL printer would corrupt).
- **[DartObjectUses](../src/main/java/ghidart/analysis/DartObjectUses.java)** seeds provenance only from stable pool instances, class allocators, and strictly verified method receivers (`receiverStorage` excludes `ARGS`, checks full 8-byte register/stack layout, and rejects ambiguous shared wrappers like `Frozen.readSelf`). Compressed 32-bit pointers stay integers until proved decompression (`HBS << 32` on ARM64 or `ADD [THR+...]` on x64). Finally, [DartTypeContracts](../src/main/java/ghidart/analysis/DartTypeContracts.java) publishes native `Tagged_<Class>` shifted pointers (`ADJ(p)->field`) and retracts only plugin-owned edits cleanly on reanalysis.

---

## 8. Stage 6: Layered UI & Unified Script / MCP Access

- **Listing-only annotations** ([DartViewsPlugin](../src/main/java/ghidart/listing/DartViewsPlugin.java), [B4aAnnotationFieldFactory](../src/main/java/ghidart/listing/B4aAnnotationFieldFactory.java)): keep pool summaries and b4a text IL out of C pseudocode.
- **Paginated Dart Records** ([DartObjectProvider](../src/main/java/ghidart/listing/DartObjectProvider.java)): inspects persisted facts lazily without triggering background decompilation.
- **Unified Program API** ([DartProgramFacts](../src/main/java/ghidart/snapshot/DartProgramFacts.java)): exposes `inspect`, `poolValues`, `referenceValues`, `records`, `relations`, `find`, `Index.dispatchTarget`, and `functionIssues` so scripts and MCP agents read the exact same database facts as the UI.

---

## 9. Scope, Known Limitations & Quick Start

- **Status**: Experimental, targeting **ARM64 & x64** ELF and Mach-O on **Ghidra 12.2 PUBLIC** (Java 25 to build from source).
- **Known limits**: Exception handlers dispatched by the VM runtime may not appear in primary-entry pseudocode (check **Analysis Status** for exception entry addresses); runtime-only state (`THR` values, dynamic heap contents, Shorebird `.vmcode` patch payloads) requires dynamic analysis or a debugger.
- **Quick start**: Install the release ZIP matching your Ghidra version via **File → Install Extensions**, import ELF via **Dart AOT ELF** (or Mach-O with `AARCH64:LE:64:dart` / `x86:LE:64:dart`), keep **Dart Program Analysis** enabled, then run **Dart → Analyze Functions…** on functions of interest and browse object graphs via **Dart → Browse Dart Records**.

Project repository: <https://github.com/yzctzl/ghidart>
