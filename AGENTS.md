# ghidart

`ghidart` is a Ghidra extension for ARM64 and x64 Dart AOT binaries (ELF and
Mach-O, Dart SDK 2.10–3.14+). Flutter release binaries ship both native machine
code and Dart VM snapshots that reconstruct objects, entry points, and dispatch
tables. Ghidra can decode instructions, but cannot tell from an indirect call
which Dart method ran or what object it returned. Our goal is to make Ghidra's
**native decompiler C output** faithfully reflect the original Dart source code
logic—so an analyst can trace data flow and verify every claim against
disassembly and snapshot facts.

Anchor your mental model on `chained` in [tests/fixtures/dispatch.dart](tests/fixtures/dispatch.dart):
`factory.create().fetch(flag).text`. The first call's result is the second
call's receiver, and the second call's result determines which object's `text`
field is read. Even when the selector resolves to method name `fetch`, two
distinct implementations may remain reachable. **Preserving genuine ambiguity is
more important than turning an indirect call into a pretty but false direct
call.** Evaluate every change with two questions: *What can a user now infer
correctly?* and *When the next Dart SDK or Ghidra release lands, how many places
must a maintainer update?*

---

## Architecture at a Glance

### Two Analysis Phases, Three Data Layers

1. **Program Analysis (Import / Startup)** — starts at
   `DartStartupAnalyzer.analyzeProgram`:
   - **L2 (Snapshot)** (`DartSnapshotAnalyzer`): decodes VM/isolate snapshots
     for `Code` ranges, classes, fields, object pools (`PP`), `Thread` (`THR`),
     dispatch tables (`GDT`), and exception tables. Snapshot hashes only rank
     candidate `DartVersionProfile`s; structural byte/reference validation is
     the actual proof.
   - **L3 (Optional `b4a.json`)** (`B4aImportAnalyzer`, [doc/B4A_INTERFACE.md](doc/B4A_INTERFACE.md)):
     enriches names, layouts, and boundaries on the **same** Ghidra functions
     and objects—never parallel identities or duplicate namespace trees.
   - **Fallback & L1 (Machine Code)** (`DartInstructionsTable`, `DartFunctionAnalyzer`):
     recovers remaining boundaries from standalone instruction tables, then
     machine-code prologues/CFG. **L1 must work without snapshot hashes, object
     layouts, or `b4a.json`.**
2. **Function Semantic Analysis (On-Demand)** — starts at
   `DartAnalysisTasks.analyzeFunctions`:
   - `DartValueAnalyzer` coordinates `DartAbiAnalyzer` (helper/stub contracts,
     Parameter ID, argument/return/float/pair/C-leaf recovery), `DartObjectIndex`
     / `DartObjectUses` / `DartDispatchCalls` (receiver tracking, GDT method
     names, declared/runtime type and field propagation), and Ghidra's native
     `DecompInterface`.
   - Always check three layers separately: **saved facts** (what the plugin
     knows), **High P-code** (what Ghidra's decompiler used), and **freshly
     decompiled C** (what the user sees). Seeing a field in Dart Explorer does
     not prove the decompiler used it.

### Four Coordinate Systems (Never Conflate Them)

- **File / stream offset**: bytes in the container or snapshot stream.
- **RVA**: offset relative to Ghidra's program image base (`imageBase + RVA`).
- **Snapshot `refId`**: per-scope ID (VM, isolate, or deferred loading unit).
- **`PP` / `THR` byte offset**: offset from the pool or `Thread` base (account
  for `DartTarget.poolTag()`, e.g. `+1` on x64 `R15`).

---

## Quick Start From a Clean Clone

Requires a full JDK (version per [README.md](README.md) and [.github/workflows/release.yml](.github/workflows/release.yml)),
an unpacked Ghidra PUBLIC directory (`GHIDRA_INSTALL_DIR`), Python 3 (for
headless runners), and the repo's Gradle Wrapper (`./gradlew`, or `gradlew.bat`
on Windows). No Dart SDK, `b4a.json`, MCP server, or private samples are needed
for the core test suite.

```sh
# Optional read-only overview of git state, toolchain hints, and local manifests
python3 .agents/skills/ghidart-development/scripts/context.py

# Fast offline + packaging checks (still needs Ghidra classpath)
./gradlew -PGHIDRA_INSTALL_DIR="$GHIDRA_INSTALL_DIR" test verifyExtension

# Full CI baseline (offline + synthetic ARM64/x64 headless integration tests)
./gradlew -PGHIDRA_INSTALL_DIR="$GHIDRA_INSTALL_DIR" check
```

If `GHIDRA_INSTALL_DIR` is already set in `gradle.properties` or the
environment, omit `-PGHIDRA_INSTALL_DIR=...`. Keep private binaries, scratch
Ghidra projects, and logs inside gitignored `local/` (Ghidra rejects project
paths with `.`-prefixed directory segments).

For documentation: [README.md](README.md) (user guide), [doc/ANALYSIS.md](doc/ANALYSIS.md)
(design), [doc/SOURCE-MAP.md](doc/SOURCE-MAP.md) (code entry points), and
[tests/README.md](tests/README.md) (all Gradle test suites).

---

## Core Engineering Invariants

- **Scope**: Official **stable** Dart SDKs on ARM64 and x64 (ELF and Mach-O).
  Windows Flutter AOT binaries are ELF `app.so`, not PE—never detect OS/ABI
  from container format alone.
- **Fix the first wrong layer**: Trace SLEIGH → CFG → ABI → PP/THR →
  Object/Dispatch and fix where the first factual error occurs. Never mask a
  missing return, broken ABI, or bad P-code with string rewrites or cosmetic
  comments.
- **Structured facts, single ownership, safe revocation**: Never parse EOL
  comments, display-name prefixes, or C text back into semantic decisions; use
  `DartObjectFacts` / `DartProgramFacts`. Route plugin-owned PRE comments and
  call overrides through `DartOwnedFacts` so only the creator revokes them,
  creation and revocation share the same evidence check, and user edits survive
  re-analysis.
- **Conservative under conflict**: Unknown is acceptable; a wrong certainty
  poisons the entire call chain. Reject order-dependent first-match,
  budget-exhausted unanimity, partial x64 sub-register writes (`AL`/`AX`), and
  field-layout propagation across `implements`. Index **all** classes (including
  layout-less VM classes like `_OneByteString`, `_Uint8List`) before claiming
  GDT selector unanimity.
- **Pragmatic per-architecture code**: Keep ARM64 and x64 instruction
  recognizers clear and separate; share evidence evaluation, conflict handling,
  and persistence. Introduce a shared abstraction only when a second concrete
  case proves what it saves.
- **Database upgrade invariance**: When changing published facts, analysis
  ordering, or SLEIGH/CSPEC semantics, check `PublishStep`,
  `DartStartupAnalyzer.needsUpgrade`, and `.ldefs` minor versions—and verify
  both **fresh imports** and **existing-database upgrades**.
- **Escalation gate**: Proceed directly on scoped bug fixes and verified
  improvements. Discuss **problem → root cause → options → trade-offs** before
  changing analysis entry points, L1/L2/L3 precedence, the `b4a.json` contract,
  breaking database schemas, or external/release actions (push, tag, publish).
  Public docs default to English; keep existing `*.zh-CN.md` mirrors in sync.

---

## Specialized Skills (`.agents/skills/`)

Load the skill that matches your task—or read its Markdown directly if no skill
loader is active:

| Task | Skill |
| --- | --- |
| Environment setup, codebase navigation, bug triage, new feature design, refactoring | [ghidart-development](.agents/skills/ghidart-development/SKILL.md) |
| Wrong pseudocode (receivers, GDT, args, returns, fields, switches, exceptions, P-code) | [ghidart-decompile-audit](.agents/skills/ghidart-decompile-audit/SKILL.md) |
| Dart stable / Ghidra PUBLIC upgrades, snapshot decode failures, Shorebird, format regressions | [ghidart-sdk-compatibility](.agents/skills/ghidart-sdk-compatibility/SKILL.md) |
| Read-only code review, release readiness, or cross-session / cross-agent handoff | [ghidart-review-handoff](.agents/skills/ghidart-review-handoff/SKILL.md) |
