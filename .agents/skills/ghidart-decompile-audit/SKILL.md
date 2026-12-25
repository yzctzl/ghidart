---
name: ghidart-decompile-audit
description: >-
  Diagnose and fix semantic errors in Ghidra's native Dart pseudocode by
  comparing Dart source, machine instructions, snapshot facts, and raw/High
  P-code. Use for missing receivers, GDT dynamic calls, wrong arguments or
  return values, extraout/CONCAT artifacts, broken switches/exceptions/async
  CFG, wrong field types, or PP/THR/Bool/SLEIGH bugs. In read-only review mode,
  gather evidence without modifying code.
---

# Auditing & Fixing Dart Decompilation Semantics

State the exact Dart behavior an analyst should be able to deduce from Ghidra's
native C output before touching code—for example: *"the second call's receiver
is the first call's return value, and the final field read dereferences that
second return value."* Pretty names, fewer temporary variables, or
`extraout_ == 0` do **not** prove semantic equivalence.

---

## 1. Three-View Ground-Truth Method

For any target function (from a built-in fixture or an open-source Dart/Flutter
app with a matching source tag):

1. **Collect three views together**:
   - **Original Dart source** (or, without source, observable branches,
     register/stack reads, calls, and downstream uses).
   - **Machine instructions + raw/High P-code** (`Instruction.getPcode()` and
     `HighFunction` ops in a fresh `DecompInterface`).
   - **Freshly decompiled C** (never trust stale GUI caches or old logs).
2. **Verify against Dart SDK compiler codegen** when explaining VM idioms—look
   up the matching SDK revision under `runtime/vm/`:
   - Calling conventions & registers: `constants_{arm64,x64}.h`,
     `compiler/backend/dart_calling_conventions.cc`
   - IR & codegen: `compiler/backend/il.cc`, `il_{arm64,x64}.cc`,
     `flow_graph.cc` (`ReturnRepresentationOf`)
   - Stubs & boxing slow paths: `compiler/stub_code_compiler*.cc`
   - Exceptions & `CatchEntryMoves`: `exceptions.cc`, `code_descriptors.h`
   If no matching SDK source is available, state explicitly that proof stops at
   the observed machine instructions.
3. **Check scope invariance**: Compare analyzing the function **solo**, **from
   its caller**, **in a batch**, and **after a database reopen/upgrade**.
   Divergence across scopes usually indicates order-dependent inference,
   missing callee preparation, or stale cached prototypes.

---

## 2. Calibrating With Built-In Fixtures

The repository ships minimal Dart sources in `tests/fixtures/` whose ground
truth is known directly from source:

- [dispatch.dart](../../../tests/fixtures/dispatch.dart) (`dispatchTest` /
  `VerifyDartDispatch`): `localNested` (field → receiver → `fetch().text`) vs
  `chained` (`create()` return → receiver → `fetch(flag).text`), plus floating
  (`price`/`cost`) and pair (`width`) dispatch results.
- [arguments.dart](../../../tests/fixtures/arguments.dart) (`argumentsTest` /
  `VerifyDartArguments`): mixed CPU/FPU/stack inputs (`abiMix`), generic
  dispatch type vectors (`forward`, `usesResult`), closures (`viaClosure` vs
  `discard`).
- [returns.dart](../../../tests/fixtures/returns.dart) (`returnsTest` /
  `VerifyDartReturns`): boxed `double` return chain (`loadBox` → `readBox` →
  `boxLoad`) plus clobber/branch/overwrite/user-signature counterexamples.
- [corpus.dart](../../../tests/fixtures/corpus.dart) (`corpusTest` /
  `VerifyDartCorpus` + `VerifyDartUpgrade`): broad language constructs verified
  after a simulated database upgrade.

Pass compiled images with `-P<suite>Inputs=local/<manifest>.json`. Without
compiled fixtures, `integrationTest` (`VerifyDartTaskFlow`, `VerifyDartX64`,
`VerifyDartObjectChain`, `VerifyDartPoolAndThr`, `VerifyDartLifecycle`) tests
synthetic contracts, but cannot replace real-binary verification.

---

## 3. Symptom-to-Root-Cause Playbook

Always fix the **first** layer where facts break:
**SLEIGH/P-code → CFG/Boundaries → ABI/Calls/Returns → PP/THR/CPOOL → Objects/Dispatch/Types**.

### A. Missing Receivers or Unresolved GDT Dynamic Calls
- **Inspect**: `DartValueAnalyzer.callInputs`, `DartObjectUses`,
  `DartDispatchCalls`, `DartSsaValues.dispatchCall`, `DartObjectIndex.dispatchSelectorMethodName`.
- **Verify in High P-code**: On `CALLIND`, input `0` is the call target; inputs
  `1..N` are the arguments. Confirm the receiver is passed explicitly and links
  via def-use to the prior call or field load.
- **Hard invariants**:
  - Index **all** classes in `DartObjectIndex`—including layout-less VM classes
    (`_OneByteString`, `_StringBase`, `_Uint8List`, `_List`, `_GrowableList`).
    Excluding them causes survivorship-bias false positives when
    `DispatchTableGenerator` packs unrelated selectors into one slot.
  - Require strict unanimity across candidate methods (after receiver
    `upperBoundClasses` narrowing). Multiple implementations sharing one method
    name justify a `/* GDT: <method> */` comment, **not** devirtualizing to one
    arbitrary target.

### B. Wrong Argument Count, Closures, SwitchableCall, or Native C-Leaf Calls
- **Inspect**: `DartArguments` (PP arguments descriptor), `DartArgumentCalls`,
  `DartStubContracts`, `DartLeafCalls`, `DartRegisterLiveness`.
- **Hard invariants**:
  - Separate managed Dart ABI (CPU bank + FPU bank + reverse stack args +
    descriptor/type-args/receiver) from inline C-leaf ABI (`EnterCFrame`..
    `LeaveCFrame`).
  - On **Windows x64 ELF**, `kArgumentIntRegXorFpuReg = true` (int and FPU args
    share slot numbers) and calls require 32-byte shadow space.
  - On x64, `AL`/`AX` writes do **not** define full `RAX`; only 32-bit (`EAX`)
    or 64-bit (`RAX`) writes do.
  - When a caller-scan budget is exhausted, **reject** pass-through inference
    rather than treating the partial scan as unanimity.
  - When two Dart parameter orderings compile to identical physical register
    assignments, keep physical order—do not fabricate source order.

### C. Lost Return Values, `extraout_`, or `CONCAT`
- **Inspect**: `DartAbiAnalyzer` (`ReturnContracts`, `recoverFloatingReturns`,
  `preparePairResults`), `DartThreadCalls`, `data/languages/{AARCH64,x64}dart.slaspec`.
- **Hard invariants**:
  - Check **all** normal exits (including sentinel-checked returns and async
    `SuspendStub` paths) plus caller consumption; exclude only proved
    no-return calls.
  - For sibling/peer return propagation, verify **all** valid candidates agree;
    stop on conflict (never take order-dependent first-match).
  - For `CONCAT` on floating-point values, check raw P-code first: if the full
    64-bit `double` still reaches the store, it is a lane-representation issue
    (e.g. x64 `MOVAPS`/`XORPS`), not a lost value. Any `.slaspec` override must
    preserve exact hardware semantics (all lanes, flags, non-target encodings);
    on x64 `ia.sinc`, include full 64-bit context constraints
    (`longMode=1 & lockprefx=0 & vexMode=0 & mandover=0 & addrsize=2 & (opsize=1 | opsize=2)`)
    and bump `.ldefs` minor version.

### D. Missing Branches, Switches, Exceptions, or Async Continuations
- **Inspect**: `DartSwitchTables`, `DartExceptionHandlers`,
  `DartExceptionEdges`, `DartAotAnalyzer` (`disassembleX64SuspendResumes`),
  `DartPcodeInjectLibrary` (`TryEdge`).
- **Hard invariants**:
  - **Switches** (`IndirectGotoInstr`): validate `Int32` `TypedData` CID, index
    scaling, and clamp targets to the current `Code` payload. When expanding a
    function body, **union** with the existing body so L2-attached exception
    handler blocks are never dropped, and ensure newly reachable cases receive
    PP/THR reference analysis.
  - **Exceptions**: Separate three distinct milestones—(1) handler located,
    (2) CFG edge injected into Ghidra (`injectableHandlerForCall`), and
    (3) `CatchEntryMoves` local-variable/constant replay. Never suppress
    missing-dataflow diagnostics when only (1) or (2) is complete.
  - **Async**: Respect x64 `kResumePcDistance == 5` post-`await` resume points
    and avoid marking async functions no-return solely because their final tail
    calls `exit()`.

### E. Wrong Field Names, Object Types, Bool, or PP/THR Presentation
- **Inspect**: `DartObjectFacts`, `DartObjectIndex`, `DartObjectUses`,
  `DartTypeContracts`, `DartPoolReferences`, `DartThreadAnalyzer`,
  `DartConstantPool`.
- **Hard invariants**:
  - `extends` preserves prefix field layout; `implements` does **not**. Never
    propagate struct offsets across `implements`.
  - Dart `Bool` is a tagged heap object (`NULL + 0x20`/`0x30`, bit 4). Never
    print C `true`/`false` if downstream bit-4 tests (`>> 4 & 1`) or `^ 0x10`
    remain visible—keep `DartTrue`/`DartFalse` unless producer and consumer are
    consistently lifted.
  - Mutable/patchable pool slots must keep live loads, not `CPOOLREF` constants.

---

## 4. Verification & Reporting Standard

- Every fix requires a **positive regression** and at least one **nearby
  counterexample** (conflict, redefinition, revocation on evidence removal,
  user-edit preservation).
- Verify on **both ARM64 and x64** (and across a second independent app/fixture
  when adding general heuristics).
- Report: before/after native C snippets, function and instruction addresses,
  SDK/machine evidence, exact pass/fail denominators, and what remains
  unrecovered.
