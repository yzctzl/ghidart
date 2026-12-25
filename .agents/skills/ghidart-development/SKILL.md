---
name: ghidart-development
description: >-
  Onboard to ghidart from scratch, set up a clean build/test environment,
  navigate subsystems, diagnose import/analysis/UI bugs, and design or refactor
  features cleanly. Use for general development, debugging, and starting new
  work in ghidart. For deep pseudocode semantics, upstream SDK/Ghidra upgrades,
  or read-only reviews, use the dedicated skills.
---

# Developing & Debugging ghidart From Zero

Start every task from an observable, falsifiable symptom or target behavior—not
from assumptions about prior history.

---

## 1. Clean-Clone Build & Test Loop

Check [README.md](../../../README.md) and [.github/workflows/release.yml](../../../.github/workflows/release.yml)
for the branch's exact JDK and Ghidra PUBLIC version.

```sh
# 1. Inspect checkout, toolchain hints, and optional local test manifests (read-only)
python3 .agents/skills/ghidart-development/scripts/context.py

# 2. Verify Gradle + JDK alignment
./gradlew --version

# 3. Fast offline checks (code index, snapshot layouts, object facts, ZIP whitelist)
./gradlew -PGHIDRA_INSTALL_DIR="$GHIDRA_INSTALL_DIR" test verifyExtension

# 4. Full CI baseline (adds synthetic ARM64/x64 headless integration tests)
./gradlew -PGHIDRA_INSTALL_DIR="$GHIDRA_INSTALL_DIR" check
```

**Environment rules**:
- **Cross-platform**: POSIX examples use `./gradlew`; on Windows use
  `gradlew.bat`. Gradle project properties (`-PGHIDRA_INSTALL_DIR=...` or
  `gradle.properties`) override environment variables. Never commit
  machine-local paths or `gradle.properties`.
- **Installed extension sync**: If `GHIDRA_INSTALL_DIR` does not have `ghidart`
  installed, the test runner unpacks the freshly built ZIP into a disposable
  profile. If it *is* installed and stale, the runner aborts with
  `Installed ... differs`. Update it with
  `./gradlew verifyExtension installExtension` (or point at a clean Ghidra
  copy). Always remind the user to restart a running Ghidra GUI after
  `installExtension`. Never mutate a user's installation during a read-only
  review.
- **Debugging test failures**: Read `build/headless/<task>/<case>.log` for the
  first exception and the script's final success marker (a zero exit code alone
  does not prove a Ghidra script ran to completion). Never run two Gradle tasks
  that share the same headless log directory in parallel.
- **No private assets required**: `check` runs completely offline with zero
  Dart SDK, `b4a.json`, or app samples. When you do have compiled Dart fixtures
  (see [tests/README.md](../../../tests/README.md)), run targeted suites via
  `-P<suite>Inputs=local/<manifest>.json` (`argumentsTest`, `dispatchTest`,
  `returnsTest`, `corpusTest`, `compatibilityTest`, `regressionTest`,
  `tableTest`, `engineTest`).
- **VS Code Java cache**: If VS Code reports a missing `init.gradle` while
  `./gradlew` succeeds, clean the Java Language Server workspace per
  [README.md](../../../README.md); do not hack `build.gradle`.

---

## 2. Navigating the Codebase by Subsystem

Use [doc/SOURCE-MAP.md](../../../doc/SOURCE-MAP.md) for the full map. High-level
entry points:

| Subsystem | Key Classes / Files |
| --- | --- |
| **Loader & Language / SLEIGH** | `DartElfLoader`, `DartTarget`, `data/languages/{AARCH64,x64}dart.{slaspec,ldefs,pspec,cspec}`, `gradle/compiler-specs.gradle` |
| **Program Startup & Boundaries** | `DartStartupAnalyzer`, `DartAotAnalyzer`, `DartFunctionAnalyzer`, `DartSwitchTables`, `DartInstructionsTable` |
| **L2 Snapshot & L3 b4a** | `DartSnapshotHeader`, `DartVersionProfile`, `DartClusterParser`, `DartSnapshotAnalyzer`, `DartObjectGraph`, `DartObjectFacts`, `DartEngineStubs`, `B4aImportAnalyzer` |
| **ABI, Calls, Returns, Exceptions** | `DartAbiAnalyzer`, `DartArgumentCalls`, `DartDispatchCalls`, `DartStubContracts`, `DartThreadCalls`, `DartLeafCalls`, `DartRegisterLiveness`, `DartExceptionEdges`, `DartPcodeInjectLibrary` |
| **PP / THR / Constants / Ownership** | `DartPoolReferences`, `DartPoolValues`, `DartThreadAnalyzer`, `DartConstantPool`, `DartOwnedFacts`, `DartSlotViews` |
| **Objects, Types & Value Flow** | `DartValueAnalyzer`, `DartObjectIndex`, `DartObjectUses`, `DartSsaValues`, `DartTypeContracts`, `DartFunctionFacts` |
| **UI, Explorer & Script/MCP API** | `DartViewsPlugin`, `DartAnalysisTasks`, `DartExplorerProvider`, `DartObjectProvider`, `DartProgramFacts` |

### Why a Headless Script Can Differ From Clicking a Menu Action

Before blaming a bug on "GUI only", align these two behaviors in
`DartAnalysisTasks` and `DartValueAnalyzer`:
1. **Selection normalization**: The GUI menu converts arbitrary address
   selections to enclosing function entry points before calling
   `analyzeFunctions`. Passing a mid-function address directly from a script
   may match nothing.
2. **Entry point**: Calling `DartValueAnalyzer.added` analyzes only the given
   entries without first preparing callee return summaries (`prepareRoot`),
   whereas `analyzeFunctions` prepares bounded callee summaries first.
3. **Decompiler output**: `analyzeSelected` disables C syntax generation while
   running; to inspect the final C pseudocode a user sees, open a fresh
   `DecompInterface` (as in `VerifyDartDispatch`).

---

## 3. Fast Bug Triage

Always start by checking **Dart → Analysis Status**, Console logs, selected
language/compiler spec, and binary format. Then narrow down by symptom:

| Symptom | Where to Trace First |
| --- | --- |
| No functions, or only partial functions | Verify loader & processor (`AARCH64:LE:64:dart` or `x86:LE:64:dart`, `dart`). Trace `DartStartupAnalyzer.analyzeProgram` → `publishSnapshot` → `importSidecar` → `recoverMissing`. For old DBs check `needsUpgrade`. |
| Functions exist, but missing args / returns / fields | Run **Analyze Functions…** on one function. Check `ABI-only`, per-function timeout, incomplete CFG, and `DartValueAnalyzer.savedValues`. If facts exist, inspect native signature and High P-code in a fresh `DecompInterface`. |
| Works once, breaks on reopen / re-run / old DB | Compare fresh import vs second pass vs simulated upgrade on a copy. Check `PublishStep` versions, `DartStartupAnalyzer.needsUpgrade`, `.ldefs` minor versions, `DartFunctionFacts` invalidation, and `DartOwnedFacts` revocation. |
| String exists in snapshot, no XREF or C literal | Trace the instruction's `PP` byte offset through `DartPoolReferences` → `DartObjectFacts` / `DartPoolValues` → `DartStrings` → `DartConstantPool` (`PoolValue` CPOOLREF). Deserialized existence does not imply a code reference. |
| Facts look right in DB, missing in UI / Explorer / MCP | Trace `DartViewsPlugin` action/selection → `DartExplorerProvider` or `FieldFactory`. Verify MCP is attached to the same program/version as CodeBrowser. |

---

## 4. Designing & Building a New Capability From Scratch

Whether you are adding a new semantic pass, supporting a new Dart codegen idiom,
or refactoring an existing analyzer:

1. **Define a falsifiable example and a counterexample first**:
   - Positive case: exact Dart behavior (or machine-code pattern) that should
     now appear accurately in native C / High P-code.
   - Nearby counterexample: an almost-identical case where evidence is missing,
     conflicting, or user-edited, and the analyzer **must** stay unknown or
     preserve the user's edit.
2. **Trace the full vertical slice**:
   - Producer (snapshot / instruction / P-code) → persisted fact
     (`DartObjectFacts`, `DartFunctionFacts`, `DartOwnedFacts`) → consumer
     (Ghidra prototype, type, reference, or P-code injection) → fresh
     `DecompInterface` verification.
   - Ask: *Is raw evidence missing, is the inference rule wrong, or is Ghidra
     ignoring a fact we already have?*
3. **Keep architecture clean as you build**:
   - Keep ARM64 and x64 instruction pattern matching in their respective
     helpers; centralize evidence evaluation, conflict rejection, persistence,
     and revocation.
   - Route every plugin-managed PRE comment and `CALL_OVERRIDE_UNCONDITIONAL`
     through `DartOwnedFacts`.
   - Avoid adding SLEIGH overrides for generic instructions unless machine
     semantics genuinely require it; verify exact P-code equivalence on
     non-target instructions and bump `.ldefs` minor version when needed.
4. **Add the smallest honest test at the right layer**:
   - Pure parser / index / facts logic → `tests/offline/` (runs in `test`).
   - Ghidra DB / decompiler / lifecycle / revocation → `tests/headless/`
     (registered in `tests/run.py`, runs in `integrationTest` or a fixture
     suite).
   - Real Dart compiler codegen → extend or add a minimal fixture in
     `tests/fixtures/` and verify the compiled AOT binary actually emits the
     intended instructions (not inlined or devirtualized away).
5. **Verify before wrapping up**:
   - Run the closest targeted suite first, then `./gradlew check` (and
     `installExtension` + real-binary checks when touching analysis/SLEIGH).
   - Report what changed, what was verified (with exact denominators), what was
     *not* tested, and any remaining limitations.
