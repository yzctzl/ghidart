# Testing ghi-dart

Start with a failing example of the observable bug. Add a nearby counterexample
where the analyzer must leave the result unknown. Prefer a public task and a
database query over reflection or a snapshot of an entire decompiler listing.

## Checks on a clean checkout

Use the build prerequisites in the README, Python 3 and a Linux Ghidra distribution.
Run `./gradlew check` before submitting a change. The release workflow runs the
same check. No Dart SDK, b4a checkout or application download is required.

* `test` runs `testCodeIndex` using the JDK source launcher and Ghidra's Gson.
  It checks image identity, slice offsets, entry roles and invalid ranges.
* `integrationTest` loads the ZIP in an isolated profile. If the distribution
  already has the extension, its runtime classes and data must match. Run
  `./gradlew installExtension check` to update that installation deliberately.
  Synthetic ARM64 programs exercise bounded fallback, dispatch, field access,
  compressed values, literal safety, cancellation, invalidation and reruns.

Logs are in `build/headless/<task>/`. Each script must reach its final marker.
A zero process exit alone does not mean Ghidra executed a script successfully.

## Local checks with real inputs

Keep generated binaries, RVA lists and sidecars in ignored `local/`. Use paths
relative to the checkout or absolute paths. Neither local task downloads inputs.

For `./gradlew regressionTest`, create `local/regressionTest.json` with the
binary, matching export, and hexadecimal RVAs of four functions from
[main.dart](fixtures/main.dart). Example for one Dart 3.13.7 build:

```json
["local/app.so", "local/b4a.json", "make=117070", "use=1170c4", "method=117084", "greet=11705c"]
```

To regenerate, use matching SDK and ARM64 gen_snapshot builds. Compile with
`dartaotruntime gen_kernel_aot.dart.snapshot --platform=vm_platform_strong.dill --aot --tfa -o local/main.dill tests/fixtures/main.dart`
using the paths in that SDK. Then run
`gen_snapshot --no-inline-alloc --snapshot_kind=app-aot-elf --elf=local/app.so --save-debugging-info=local/app.debug.so local/main.dill`.
Export the resulting image with b4a. Recheck RVAs against the new export,
including Frozen.readSelf for method. Never reuse addresses by SDK version.

The suite checks startup with invalid and valid sidecars, both standalone
sources, both import orders, and a simulated VM-only graph with an export.
It compares the selected object uses and checks field and string rendering,
return-type revocation, and user edits. The VM-only case tests consumption,
not recovery from a corrupted cluster stream.

For `./gradlew compatibilityTest`, put a JSON array of standalone ARM64 binary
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

For the split 3.11.5 and merged 3.13.7 fixtures, run the parser checks after
building. Pass paired images with distinct hashes. The test changes root counts
in memory, checks table order and rejects conflicting names and wrong engines.

```sh
mkdir -p build/unit
CP="build/libs/ghidart.jar:$GHIDRA_INSTALL_DIR/Ghidra/Framework/Generic/lib/*:build/unit"
javac -cp "$CP" -d build/unit tests/unit/EngineRootsTest.java
java -cp "$CP" ghidart.snapshot.EngineRootsTest path/to/split/libapp.so path/to/merged/libapp.so
```

For `./gradlew tableTest`, list standalone images with independent tables in
`local/tableTest.json`. Use a small merged image first, then a split image and
another merged image. The test damages Alloc, Fill or Roots in a temporary
database, cycling through those stages. It checks every expected primary
entry and verifies that its body stays inside the original payload. It also
damages the first image's table to verify that L1 still runs. The original
files are never changed.

Run `./gradlew check regressionTest compatibilityTest` for a local release check.
Open CodeBrowser separately to check menu placement, navigation and responsiveness.
