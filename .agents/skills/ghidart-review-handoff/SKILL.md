---
name: ghidart-review-handoff
description: >-
  Perform a strict read-only technical review of ghidart commits, uncommitted
  changes, third-party reports, or release candidates, or write a concise
  cross-session / cross-agent handoff. Use for code review, release readiness,
  and handoffs. When the user only asks for a plan or review, keep the repo
  read-only and do not implement changes.
---

# Peer Review, Release Readiness & Handoff

Identify what decision the user needs: a **review** answers *"which claims are
proven, and what should block merge or release?"*; a **handoff** answers
*"where can the next developer pick up without duplicating work?"* Scale the
report to the actual findings—do not pad empty sections.

---

## Mode 1 — Strict Read-Only Code & Semantic Review

1. **Stay strictly read-only**: Do not edit source files, staging area, user
   Ghidra installations, or user Ghidra databases. Put scratch review logs in
   gitignored `local/`.
2. **Inspect the exact diff & artifact identity**:
   - Check `git diff <base>...HEAD` (branch changes) or `git diff <base> HEAD`
     (two concrete commits), plus `git diff --cached`, `git diff`, and untracked
     files separately.
   - Before trusting any headless/GUI run, verify the installed extension JAR
     matches the current build (compare SHA-256) and note whether uncommitted
     edits were included. Never cite stale logs as proof for current `HEAD`.
3. **Trace from producer to consumer to rejection**:
   - Pick real user-visible changes and verify them independently against
     disassembly, High P-code, fresh `DecompInterface` C output, and Dart SDK
     source (see [ghidart-decompile-audit](../ghidart-decompile-audit/SKILL.md)).
   - Check the **8-point soundness list**:
     1. *Return values*: consistent across solo, caller, and batch scopes (CPU,
        `double`, pair, sentinel-checked, async)?
     2. *Bool / Smi / Tagged*: any C `true`/`false` mixed with bit-4 tests or
        `^ 0x10`?
     3. *Switch & exception CFG/dataflow*: targets clamped to `Code` payload,
        exception blocks preserved on `setBody()`, un-replayed `CatchEntryMoves`
        reported honestly?
     4. *Ownership & revocation*: owned via `DartOwnedFacts`? Non-owned
        `ANALYSIS` overrides and user edits preserved?
     5. *Conflict rejection*: any order-dependent first-match, budget exhaustion
        treated as unanimity, or layout-less VM class skipped in GDT checks?
     6. *Database upgrade path*: `PublishStep` versions,
        `DartStartupAnalyzer.needsUpgrade` (same `PIPELINE_VERSION`), and
        `.ldefs` minor versions verified on old DBs?
     7. *Test assertion strength*: fail on missing target functions? Assert real
        def-use / semantics instead of brittle `uVarN` names or `extraout_ == 0`?
     8. *Maintainability*: give a concrete next-change example (e.g. how many
        places must change to add one return/call form?), not vague complaints
        about file length.
4. **Report clearly** (see [references/review-template.md](references/review-template.md)):
   Lead with highest-impact findings (P0 semantic/corruption vs P1
   lifecycle/upgrade/maintainability), distinguish **reproduced on real binary**
   from **confirmed in code path**, and state what was *not* tested.

---

## Mode 2 — Release Readiness & Cross-Agent Handoff

- **Handoff** (see [references/handoff-template.md](references/handoff-template.md)):
  Keep it as concise as a direct email to a colleague—exact git state,
  verified vs unverified matrix with explicit denominators, active
  counterexamples, deferred decisions with rationale, and exact portable
  reproduction commands. Never include personal paths, credentials, or private
  binaries in shared handoffs.
- **Release readiness**: Verify commit/working-tree cleanliness, installed
  extension sync, required test suites ([tests/README.md](../../../tests/README.md)),
  and [.github/workflows/release.yml](../../../.github/workflows/release.yml)
  trigger/publish conditions (local tag vs pushed tag vs CI ZIP release). Never
  push, merge, tag, or publish without explicit authorization.
