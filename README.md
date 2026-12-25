# ghidart

English | [简体中文](README.zh-CN.md)

A Ghidra extension for ARM64 and x64 Dart AOT in ELF and Mach-O. It recovers Dart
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

If VS Code reports a missing Java extension `init.gradle` after an extension
update, run **Java: Clean Java Language Server Workspace** from the Command
Palette and choose **Reload and delete**. This rebuilds the Java project cache
without changing source files. If needed, follow with **Java: Reload Projects**.
An ordinary window reload can retain the stale Gradle import settings.

## Analyze a file

On Android, `libapp.so` normally suffices. If the predefined symbol count changes, ghi-dart can check the shifted roots against a matching `libflutter.so` for the same CPU in the same directory.

1. For ELF, select **Dart AOT ELF**. For Mach-O, use Ghidra's loader, select the
   matching slice and choose `AARCH64:LE:64:dart` for ARM64 or `x86:LE:64:dart`
   for x64. Choose compiler `dart`.
   Use `dart-r23` for Dart 2.13-era binaries known to use x23 as a dedicated heap
   base. For ELF with modified snapshot markers, select the Dart language manually
   in the standard ELF loader.
2. Open the program in CodeBrowser and accept Ghidra's analysis prompt. Keep
   **Dart Program Analysis** enabled. It reads snapshot objects and boundaries first.
   A matching `b4a.json` adds names and layouts and can supply boundaries even
   if decoding fails. If neither supplies boundaries, ghi-dart checks the independent
   instruction table before scanning the remaining Dart code. **Dart Native Stack** and **Dart Native References**
   handle native functions separately. Check **Dart → Analysis Status** and Console.
3. Open the Decompiler on a function. Use **Dart → Analyze Functions…** for deeper
   ABI and value recovery. Without a selection it targets the current function;
   with a selection it targets the intersecting functions. The dialog shows the
   count. Whole-program function analysis requires an explicit scope choice.

**Dart → Analyze Program…** operates on the entire program, even if addresses
are selected. Dart tasks are not duplicated under **Analysis → One Shot**. Run it again to import newly supplied data or refresh
incomplete stages; existing valid results and user edits are preserved.

### Options and troubleshooting

- **Dart → Settings…** stores program and function settings. Provide a `b4a.json`
  path or a parent AOT binary for a loading unit here. Function settings include
  ABI-only recovery, a per-function timeout (20 seconds by default), PP/THR/HBS
  naming, and optional observed memory shapes. Automatic analysis and menu tasks share the program settings.
- **Dart → Browse Dart Records** & **Dart Explorer** provide overview, function entries, value chain,
  PP/THR, decoded const fields, library/class tree browsing, and raw-record views. They read saved facts; **Analyze Function…**
  prepares missing function evidence. Browsing does not start decompilation.
- **Dart → Advanced** retains boundary-only import, recovery from a selected code
  region, individual b4a/snapshot stages and Console diagnostics. These are for
  targeted recovery or investigation, not prerequisites for normal analysis.
- Ghidra loads Dart views through the standard CodeBrowser plugin configuration.
  If previously disabled, enable **Dart analysis and records** under **File → Configure**
  and save the tool. Listing's **Dart Analysis** field is added for Dart programs.
  **Advanced → Print Diagnostics…** prints raw records, function value uses, pool
  evidence or full characters to Console. For known
  address/length/encoding, apply `dart_chars8` or `dart_chars16le`; edit raw units in **Bytes**.
- **Older databases.** Save after a language upgrade. Rerun **Analyze Functions…**
  after boundary/prototype changes. Legacy analysis settings are migrated on first
  use. Reimport into a fresh database if switching JSON generations or snapshot
  mappings, or if an old Dart 2.10–2.18 database predates the entry correction.
- **Large b4a exports.** If temporary space is limited, start Ghidra with
  `-Djava.io.tmpdir=/path/on/disk`.

## Compatibility and validation

**Experimental. Correctness and stability have only been tested on selected samples.**
The x64 backend supports managed Dart calls, snapshot and b4a imports, and
direct object-pool loads. Native runtime transitions and FFI callback tables
still have ARM64-specific rules. On Windows, import the Flutter ELF
`data/app.so` (PE AOT main binaries are outside the current scope; matching
PE `flutter_windows.dll` engines can still be read for stub-table alignment).

ARM64 machine-code analysis targets Dart 2.10 onward. Snapshot decoding covers
selected layouts. The release baseline is **Dart 3.14.5** (x64 ELF on 3.14.5 and
ARM64 ELF on Flutter 3.50.4 / Dart 3.14.4; zero VM/snapshot diff across
3.14.2–3.14.5), tested with normal, obfuscated, and unknown-hash snapshots plus
corpus/dispatch/arguments/returns semantic suites. Historical regression covers
**42 ELF fixtures across 21 selected versions**; two Mach-O fixtures were
validated previously. Not every SDK version or platform combination has been
tested, including 3.14.5 Mach-O. See
[what the tests check](doc/GUIDE.md#what-each-verification-layer-proves).

## Documentation

- [Dart AOT analysis overview](doc/ANALYSIS.md) ([简体中文](doc/ANALYSIS.zh-CN.md))
- [Guide to following and checking a function in Ghidra](doc/GUIDE.md) ([简体中文](doc/GUIDE.zh-CN.md))
- [Snapshot decoding and publication](doc/SNAPSHOT.md) ([简体中文](doc/SNAPSHOT.zh-CN.md))
- [Architecture and implementation deep dive](doc/ARTICLE.md) ([简体中文](doc/ARTICLE.zh-CN.md))
- [Source map](doc/SOURCE-MAP.md) ([简体中文](doc/SOURCE-MAP.zh-CN.md))
- [b4a interface](doc/B4A_INTERFACE.md) ([简体中文](doc/B4A_INTERFACE.zh-CN.md))

## Report an issue

For bug reports and requests to analyze a specific binary, include the app package
or AOT binary download link, your environment, reproduction steps and Console
error. [Open an issue](https://github.com/yzctzl/ghidart/issues/new/choose).

## License

Licensed under the [GNU Affero General Public License v3.0 only (AGPL-3.0-only)](LICENSE).
See [NOTICE](NOTICE) for copyright and third-party notices. Releases up to `0.5.1` remain under Apache-2.0 as originally distributed.
