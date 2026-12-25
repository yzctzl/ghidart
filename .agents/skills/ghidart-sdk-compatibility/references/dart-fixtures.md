# Building Minimal Dart AOT Fixtures

Prefer existing target binaries when available. When you need source-grounded
AOT fixtures for a specific Dart SDK version, compile from `tests/fixtures/`
(`corpus.dart`, `dispatch.dart`, `arguments.dart`, `returns.dart`, `main.dart`).
For older SDKs that lack newer Dart syntax (e.g. Records), use an equivalent
minimal snippet and note the reduced scope.

## 1. Obtaining Minimal Tools (No Full SDK Download Required)

Store downloaded tools, generated `.so` files, and `origins.json` (recording
exact URLs and revisions) under gitignored `local/notes/sdk-<ver>-<YYYYMMDD>/`.

You do **not** need to download a full ~270 MB Dart SDK archive. Using HTTP
Range requests against the remote ZIP central directory of
`https://storage.googleapis.com/dart-archive/channels/stable/release/<ver>/sdk/dartsdk-<os>-<arch>-release.zip`,
extract only:
- `dart-sdk/bin/dartaotruntime`
- `dart-sdk/bin/snapshots/gen_kernel_aot.dart.snapshot`
- `dart-sdk/lib/_internal/vm_platform_strong.dill`
- `dart-sdk/lib/libraries.json` *(required by `gen_kernel_aot`; omitting it causes `ApiError`)*
- `dart-sdk/bin/utils/gen_snapshot` *(host-arch AOT generator)*
- `dart-sdk/version`

For **cross-compiling ARM64 ELF on a Linux x64 host**, fetch the matching
Flutter release's ~2 MB `android-arm64-release/linux-x64.zip` (`gen_snapshot`):
1. Look up the Flutter release pinning the target Dart revision in
   `https://storage.googleapis.com/flutter_infra_release/releases/releases_linux.json`.
2. Read `bin/internal/engine.version` at that Flutter commit to get `<engine_hash>`.
3. Fetch `https://storage.googleapis.com/flutter_infra_release/flutter/<engine_hash>/android-arm64-release/linux-x64.zip`.

**Important**: `gen_snapshot` validates the 10-character SDK hash embedded in
the `.dill` header. Always compile `.dill` using the **exact same Dart version's**
`dartaotruntime`, `gen_kernel_aot.dart.snapshot`, and `vm_platform_strong.dill`
as the `gen_snapshot` you pass it to (mismatched patch versions fail with
`ApiError`).

## 2. Compiling Normal, Stripped, Obfuscated & Unknown-Hash Variants

Run from the repository root with matching tool paths:

```sh
mkdir -p "$OUT"
# 1. Compile Dart source to AOT kernel (.dill)
"$DART_RUNTIME" "$GEN_KERNEL" --platform="$VM_PLATFORM" --aot --tfa \
  -o "$OUT/corpus.dill" tests/fixtures/corpus.dart

# 2. Stripped ELF (for corpusTest / dispatchTest / argumentsTest / returnsTest)
# Note: --strip avoids DWARF symbols naming functions before DartSnapshotAnalyzer runs.
"$GEN_SNAPSHOT" --snapshot_kind=app-aot-elf --strip \
  --elf="$OUT/corpus-strip.so" "$OUT/corpus.dill"

# 3. Normal + separate debug oracle (for independent ELF symbol range verification)
"$GEN_SNAPSHOT" --snapshot_kind=app-aot-elf \
  --elf="$OUT/corpus-normal.so" \
  --save-debugging-info="$OUT/corpus-normal.debug.so" "$OUT/corpus.dill"

# 4. Obfuscated + stripped
"$GEN_SNAPSHOT" --snapshot_kind=app-aot-elf --obfuscate --strip \
  --elf="$OUT/corpus-obfuscated.so" "$OUT/corpus.dill"
```

- **Unknown-hash variant**: Copy `corpus-normal.so` and overwrite the 32-byte
  ASCII snapshot hash (offset `+20..+52` after magic `f5 f5 dc dc`) with zeros
  to verify structural `DartVersionProfile` selection without a hash hint.
- **Running suites**: Write the target `.so` paths into a JSON string array
  under `local/` and pass `-P<suite>Inputs=local/<manifest>.json` to
  `compatibilityTest`, `corpusTest`, `dispatchTest`, `argumentsTest`, or
  `returnsTest`. Never commit generated binaries, tools, or local manifests.
