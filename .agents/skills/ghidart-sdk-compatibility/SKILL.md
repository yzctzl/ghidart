---
name: ghidart-sdk-compatibility
description: >-
  Investigate Dart stable SDK or Ghidra PUBLIC updates, handle upstream-watch
  issues, debug snapshot decoding failures, adapt Shorebird/custom-engine
  layouts, and run cross-version format regressions. Use for SDK/Ghidra
  compatibility and snapshot decoding; for ordinary function pseudocode bugs,
  use ghidart-decompile-audit.
---

# Dart SDK & Ghidra Compatibility

First clarify which of three goals applies:
1. **Impact check ("Do we need code changes?")** — inspect upstream diffs and
   report affected layers without mutating baselines.
2. **Failing snapshot / custom engine** — reproduce the first structural
   mismatch in an isolated directory without `b4a.json` and fix the parser
   layer.
3. **Baseline upgrade** — compile and validate real target ARM64 + x64
   artifacts, run regression suites, and only then update
   `.github/compatibility.json` and both READMEs.

For **Ghidra PUBLIC** upgrades, follow [references/ghidra-upgrade.md](references/ghidra-upgrade.md).

---

## 1. Establish Baseline, Target & Upstream Diff

1. Compare `git show HEAD:.github/compatibility.json` and working-tree
   [.github/compatibility.json](../../../.github/compatibility.json). Read
   `evidence` carefully—never assume untested architectures, Mach-O, or
   intermediate versions are covered.
2. Resolve the official stable Dart release (default mode):
   ```sh
   curl -s https://storage.googleapis.com/dart-archive/channels/stable/release/latest/VERSION
   ```
   For an explicit version, fetch `stable/release/<version>/VERSION`. Preserve
   the distinction between standalone Dart stable and Flutter-pinned Dart
   revisions (beta/dev/main are out of scope).
3. Inspect the upstream diff between `<base>` and `<target>` (local SDK git
   repo or `https://github.com/dart-lang/sdk/compare/<base>...<target>`):
   ```sh
   git diff --stat "$BASE" "$TARGET" -- runtime/vm pkg/vm
   ```
   Audit serialization, class IDs, object header bit shifts (e.g.
   `DiscardedBit`/`AliveBit`), `object_store.h`, `symbols.h`,
   `stub_code_list.h`, and ARM64/x64 `constants_*`, `il_*`, `assembler_*`,
   `stub_code_compiler*`.
   - A zero-VM-diff patch release signals low risk, **not** proof of
     compatibility—real target artifacts must still be verified before advancing
     a baseline.
   - Add a new `DartVersionProfile` or table update only for a demonstrated
     serialization or codegen change; derive `class-ids.txt` and
     `snapshot-roots.json` from official SDK headers, never by guessing.

---

## 2. Debugging a Failing Snapshot

Keep the original binary untouched. Record CPU, OS, compressed-pointer mode,
container/slice, split vs merged VM/isolate, and whether it is a deferred
loading unit. Reproduce in an isolated directory with **no `b4a.json`** and
inspect the **first** candidate failure against [doc/SNAPSHOT.md](../../../doc/SNAPSHOT.md):

| First Failure | Inspect in Dart SDK | ghidart Entry Points |
| --- | --- | --- |
| Header, alignment, or entry out of bounds | `image_snapshot.*`, feature string, instruction image & entry encoding | `DartSnapshotHeader`, `DartVersionProfile`, `DartInstructionsTable`, `DartTarget` |
| Alloc count or CID mismatch | `class_id.h` order, object header tag bits, base object count | `DartClassId`, `class-ids.txt`, `DartClusterParser` |
| Fill VLE or ref error inside a cluster | `app_snapshot.cc` `WriteFill`/`ReadFill`, preceding cluster tail, scalar/ref widths | `DartClusterParser`, `DartStream` |
| Roots or stub count mismatch (incl. Shorebird) | `object_store.h`, `symbols.h`, `stub_code_list.h`, sibling engine alignment | `snapshot-roots.json`, `DartEngineStubs`, `DartLoadingUnits` |
| Snapshot decodes cleanly, pseudocode is wrong | Target `constants_*`, `il_*`, `assembler_*`, `stub_code_compiler*` | Switch to [ghidart-decompile-audit](../ghidart-decompile-audit/SKILL.md) |

Align stream cursors cluster by cluster to prove **which** payload first
over-read or under-read (e.g. a SIMD object read as refs may fail several
clusters later). Never skip arbitrary bytes to make downstream counts look
plausible. If full object-graph decoding cannot succeed, verify that
`DartInstructionsTable` and L1 machine-code recovery still work cleanly.

---

## 3. Target Acceptance & Baseline Updates

To compile minimal ARM64 and x64 target binaries without downloading full SDKs,
follow [references/dart-fixtures.md](references/dart-fixtures.md).

1. **Test normal, obfuscated, and unknown-hash variants** on both ARM64 and x64:
   - `compatibilityTest` (`VerifyDartStartup.java L2`): complete L2 publication,
     no partial recovery.
   - Debug-symbol oracle comparison (when available): count missing starts,
     extra starts, and differing endpoints separately (`compatibilityTest` alone
     does not compare ELF debug symbols).
   - Semantic suites (`corpusTest` with simulated DB upgrade, `dispatchTest`,
     `argumentsTest`, `returnsTest`) to verify native decompiler delivery.
   - Historical format-family regression when parser/profile code changed.
2. **Update metadata only after acceptance passes**:
   - Record exact versions, revisions, architectures, formats, denominators, and
     **untested combinations** (e.g. Mach-O if unavailable) in
     `.github/compatibility.json` and synchronize `README.md` +
     `README.zh-CN.md`.
   - Do not credit an adjacent Dart version's ARM64 run as proof for a newer
     version without stating the exact revision difference transparently.
   - Run `node --test tests/scripts/watch-upstream.test.cjs` and
     `./gradlew check`.
   - Never push, tag, or close GitHub issues without explicit authorization.
