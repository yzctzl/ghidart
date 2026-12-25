# Ghidra PUBLIC Release Upgrade Runbook

Use this runbook when migrating `ghidart` to a newer official Ghidra PUBLIC
release or handling a `Ghidra compatibility: X → Y` upstream-watch issue.

## 1. Diff Upstream Ghidra Changes

1. Read `ghidra_tag` in `.github/compatibility.json` and inspect
   `https://github.com/NationalSecurityAgency/ghidra/compare/<old_tag>...<new_tag>`.
2. Keep the previous Ghidra installation intact and unpack the new
   `ghidra_<ver>_PUBLIC` into a separate directory.
3. Focus specifically on:
   - **Processor specs**: `Ghidra/Processors/AARCH64/` and
     `Ghidra/Processors/x86/` (`*.slaspec`, `*.sinc`, `*.pspec`, `*.cspec`,
     `*.dwarf`).
   - **Decompiler & Modeling APIs**: `PcodeOp`, `HighFunction`,
     `DecompInterface`, `DecompilerParameterIdCmd`, `PcodeInjectLibrary`,
     `Function`, `ReferenceManager`, `ElfLoader`, `MachoLoader`.
   - **Packaging & toolchain**: `support/buildExtension.gradle`, required JDK
     and Gradle versions, and `ExtensionInstaller.validateExtensionVersion`.

## 2. Build, SLEIGH & Packaging Verification

Always pass the target Ghidra path explicitly so generated language assets come
from the new installation:

```sh
./gradlew --no-daemon -PGHIDRA_INSTALL_DIR="$NEW_GHIDRA" clean test verifyExtension check buildExtension
```

- **A green build does not prove unchanged instruction semantics**: Check every
  SLEIGH compiler warning and override priority in
  `data/languages/AARCH64dart.slaspec` and `data/languages/x64dart.slaspec`
  (especially x64 `ia.sinc` context constraints). Compare raw `Instruction.getPcode()`
  on identical instructions before and after, then inspect High P-code and C
  output on real functions.
- **Extension metadata**: Verify `extension.properties` `version` matches the
  new Ghidra version (`ExtensionInstaller` checks this) while plugin version
  stays in the description.
- **Language version**: Bump `.ldefs` minor version only if `.slaspec` or
  `.cspec` semantics changed for existing databases.

## 3. Fresh Import, Real Old-DB Upgrade & GUI Smoke Check

1. **Fresh import & suites**: Install into the new Ghidra instance using the
   same `-PGHIDRA_INSTALL_DIR="$NEW_GHIDRA" installExtension` and run
   `argumentsTest`, `dispatchTest`, `returnsTest`, `corpusTest`, plus real-app
   baselines (ARM64 + x64) if available.
2. **Real database upgrade**: `corpusTest` simulates an older plugin version,
   not an older Ghidra release. Separately open a **copy** of a project saved
   by the previous Ghidra version and verify language upgrade, `PublishStep`
   upgrade, and preservation of user names, signatures, and comments.
3. **GUI verification** (headless cannot substitute for GUI): Launch the new
   CodeBrowser and verify **File → Install Extensions** (no version mismatch),
   **Dart** menu placement, **Analysis Status**, **Browse Dart Records**,
   **Dart Explorer**, **Analyze Functions…**, and Listing's **Dart Analysis**
   field. If no GUI is available, state explicitly that GUI checks are pending.
4. **CI trial build**: `.github/workflows/release.yml` supports manual
   `workflow_dispatch` with `ghidra_tag: <new_tag>` (or `latest`) to test CI
   without publishing a release.

## 4. Update Metadata (Only After Full Acceptance)

Update `ghidra_tag` in `.github/compatibility.json`, sync Ghidra/JDK
requirements in `README.md`, `README.zh-CN.md`, and `.github/workflows/release.yml`,
and retain logs under gitignored `local/notes/ghidra-<ver>-<YYYYMMDD>/`.
