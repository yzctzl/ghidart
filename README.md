# ghidart

English | [简体中文](README.zh-CN.md)

A Ghidra extension for ARM64 Dart AOT in ELF and Mach-O. It recovers Dart
function boundaries and calling conventions, reads snapshot objects, and
connects classes, fields, pool values and strings to Ghidra's Listing and native
decompiler. A matching `b4a.json` can supply additional analysis.

## Install

Download the ZIP from [Releases](https://github.com/yzctzl/ghidart/releases) and
use the Ghidra version listed for that release. In Ghidra, open
**File → Install Extensions**, add the ZIP, and restart Ghidra.

To build from source, use Ghidra 12.2 PUBLIC, Java 25 and the included Gradle Wrapper.

```sh
export JAVA_HOME=/path/to/jdk-25
export GHIDRA_INSTALL_DIR=/path/to/ghidra_12.2_PUBLIC
./gradlew --no-daemon buildExtension
```

Install the ZIP from `dist/`, or run `./gradlew --no-daemon installExtension` and restart Ghidra.

## Analyze a file

1. For ELF, select **Dart AOT ELF**. For Mach-O, use Ghidra's loader, select the
   ARM64 slice and language `AARCH64:LE:64:dart`, and choose compiler `dart`.
   Use `dart-r23` for Dart 2.13-era binaries known to use x23 as a dedicated heap
   base. For ELF with modified snapshot markers, select the Dart language manually
   in the standard ELF loader.
2. Open the program in CodeBrowser. **Dart Startup Analysis** runs in the background.
   It first tries a matching `b4a.json` beside the binary (L3). If the export is
   missing or fails validation, it reads the snapshot (L2). If the snapshot layout
   is unsupported, it can recover functions from a confirmed Dart instruction
   range (L1). Check **Dart → Show Analysis Status** and the Console for the result.
3. Open the Decompiler on a function. Use **Dart → Analyze Current Function**
   to recover its ABI and value uses in the background. For several functions,
   select them and run **Dart Value Uses**; include callees whose return types
   you need. **Show Analysis Status** reports unprepared ABI, exception entries
   outside ordinary control flow and unresolved indirect jumps.

Use **Analysis → One Shot** to run a specific stage. **Dart b4a Import** accepts
an explicit **b4a.json path**. **Dart AOT Objects** exposes the full snapshot
object graph, and accepts **Parent AOT file** for a separately packaged loading unit.
If no managed region can be verified, select it yourself before running
**Dart Machine Code Functions**. **Dart ABI** runs storage and calling-convention
recovery alone. To choose the workflow manually, disable **Dart Startup Analysis**
in the program's analysis options.

### Options and troubleshooting

- **Dart → Show Analysis Status** shows what was saved. If the Dart menu or
  Listing's **Dart Analysis** field is missing, check **File → Configure** for
  the **Dart fact views** plugin.
- **Value Uses** decompiles the selected functions. The per-function timeout is
  20 seconds by default. **Recover ABI before value analysis** controls whether
  it recomputes the ABI. **Name L2 pool values**, **Name THR values** and
  **Name heap-base expressions** control automatic naming. **Dart ABI →
  Infer observed memory shapes** can model observed offsets through an input
  when class data is unavailable.
- **Exact character views.** For a known address, length and encoding, apply
  `dart_chars8` or `dart_chars16le`. Use **Dart → Show Characters** to see embedded
  NULs and isolated UTF-16 code units. Edit the raw UTF-16 units in **Bytes**.
- **Older databases.** Save after accepting a language upgrade. Rerun
  **Value Uses** for functions whose boundaries or prototypes have changed.
  Reimport the binary into a fresh database if it was analyzed before the old
  Dart 2.10–2.18 ARM64 entry correction, or if you switch to a different JSON
  export or snapshot mapping. The same export can be rerun to upgrade its old
  presentation.
- **Large b4a exports.** If the temporary directory is too small, start Ghidra
  with a disk-backed Java temporary directory via `-Djava.io.tmpdir=/path/on/disk`.

## Compatibility and validation

**Experimental. Correctness and stability have only been tested on selected samples.**
ARM64 machine-code analysis targets Dart 2.10 onward. Snapshot decoding covers
selected layouts. The release baseline is **Dart 3.14.2**, tested with normal and
obfuscated ARM64 ELF snapshots, SIMD constants and unknown snapshot hashes.
Historical regression covers **42 ELF fixtures across 21 selected versions**;
two Mach-O fixtures were validated previously. The selected native decompiler
checks retain a known string-literal delivery gap. Not every SDK version or
platform combination has been tested, including 3.14.2 Mach-O. See
[what the tests check](doc/GUIDE.zh-CN.md#这几种验收分别能说明什么).

## Documentation

- [Dart AOT analysis overview](doc/ANALYSIS.zh-CN.md) · Chinese
- [Guide to following and checking a function in Ghidra](doc/GUIDE.zh-CN.md) · Chinese
- [Snapshot decoding and publication](doc/SNAPSHOT.zh-CN.md) · Chinese
- [Source map](doc/SOURCE-MAP.zh-CN.md) · Chinese
- [b4a interface](B4A_INTERFACE.md) · English

## Report an issue

For bug reports and requests to analyze a specific binary, include the app package
or AOT binary download link, your environment, reproduction steps and Console
error. [Open an issue](https://github.com/yzctzl/ghidart/issues/new/choose).

[License](LICENSE)
