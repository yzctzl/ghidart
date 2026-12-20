# How the Dart VM Serializes Programs and How ghidart Reads Them Back

**English** · [简体中文](SNAPSHOT.zh-CN.md)

When analyzing [greet](ANALYSIS.md#6-recovering-two-strings-from-the-object-pool), looking up an index in `b4a.json` immediately produced the string. That index was assigned by the b4a exporter; the raw binary has no `strings[2882]` array waiting to be read. Setting JSON aside, let's walk through how the Dart VM deserializes raw snapshot bytes back into objects. Once that process is clear, shared machine-code methods like the [identical instructions with different return types](ANALYSIS.md#7-identical-instructions-with-a-different-return-type) become straightforward.

## 1. Why numbering must precede reading content

Suppose we want to serialize a Dart method: its owning `Class` references the method, and the method records its owning `Class`. Writing every member inline would both duplicate classes endlessly and loop forever on cyclic references.

The solution is to assign each object a numeric ID and write IDs for references. That creates a forward-reference problem: when reading a `Function` referencing object #42 (`Code`), Dart groups objects by type into **clusters**, and the `Code` cluster may appear later in the stream.

Dart handles forward references with two passes: **Alloc** assigns contiguous reference IDs (`refId`) to every cluster, and **Fill** reads object fields and references in the same cluster order. Reading a method records its reference to #42; once the `Code` cluster finishes Fill, record #42 supplies the instruction offset. Mutual references work the same way.

Three numbers are easy to confuse during decoding:

- **`refId`**: an object's slot in the reference table (#42 only has meaning within that table).
- **CID**: a class identifier. Many distinct `Code` objects share the `Code` CID.
- **Instruction offset**: byte offset from the start of the instructions image. Adding the loaded image base produces the navigable Ghidra address.

[L2 analysis entry](../src/main/java/ghidart/snapshot/DartSnapshotAnalyzer.java)

In the earlier example, both `Frozen.readSelf` and `Frozen`'s `text` getter resolve to `0xec54c`. Using that address as a unique method key would overwrite the first method with the second. Retaining each declaration and `refId` lets you navigate both from method to machine code and from machine code back to every method sharing it. See [snapshot overview and trade-offs](ANALYSIS.md#2-laying-out-the-snapshot).

## 2. Decoding order

### Locating the images

Start at `DartSnapshotAnalyzer.read`. It locates snapshot data and instruction sections from program symbols and memory mappings. In split layouts, the VM snapshot holds base objects shared across isolates, and the isolate snapshot references them—so the VM snapshot must be read first to initialize the isolate reference table and verify base object counts. Merged layouts combine both into one image. [Entry point](../src/main/java/ghidart/snapshot/DartSnapshotAnalyzer.java)

Some apps package deferred features separately and load them on first use (e.g. `libapp.so-2.part.so` on Android). A deferred loading unit can reference objects in the root `libapp.so` or in an earlier parent unit.

When importing a deferred unit standalone, place its root and parent units alongside it, or set **Parent AOT binary for a loading unit** under **Dart → Settings… → Program**. The parser reconstructs the parent reference table chain, verifies program identity and target layout, and decodes the unit's new `Code` and updated pool slots. [Parent loading units](../src/main/java/ghidart/snapshot/DartLoadingUnits.java)

### Parsing the stream against candidate format families

`DartSnapshotHeader` reads magic bytes, length, snapshot kind, format hash, and feature flags. The length bounds the stream; the format profile determines header counts, how CIDs unpack from cluster tags, and how reference IDs decode.

A known hash lets the parser try the most likely layout first, yet every candidate must still pass object-count, reference, and instruction-range validation. Without a known hash, the parser probes other layouts. If two layouts both reach the end while interpreting the bytes as different objects, picking either could attach method names to wrong functions—so the parser rejects ambiguous results.

[Header parser](../src/main/java/ghidart/snapshot/DartSnapshotHeader.java) · [Format families](../src/main/java/ghidart/snapshot/DartVersionProfile.java) · [Dart SDK app_snapshot.cc](https://github.com/dart-lang/sdk/blob/main/runtime/vm/app_snapshot.cc)

In **Alloc**, `readAllocCluster` assigns sequential `refId`s starting right after base objects (some scalar payloads like `Mint` are read here too). The final ID must match the header count—missing even one object can leave later IDs syntactically in-range while shifting every reference onto the wrong object.

In **Fill**, `getFillSpec` selects a reader by CID, and `fillOneCluster` reads references, scalars, or raw bytes. Some formats repeat array lengths in both Alloc and Fill; verifying they match catches stream misalignment immediately.

`Code` illustrates why layout versioning matters. The compiler may keep machine code while eliding some `Code` references, so the reader must know which references exist to locate the next record. Dart 2.12 writes the state bits after references; 2.13 writes the stack-map reference first, then state bits that govern remaining references; 2.14 moves state bits into Alloc so Fill knows the count upfront. Misreading 2.13's first reference as `owner` produces a valid-looking `refId` that actually points to a stack map.

That is why [CodeLayout](../src/main/java/ghidart/snapshot/DartVersionProfile.java) explicitly tracks state-bit placement, reference count, and the discarded-code bit independently of CID numbering. When modifying `Code` decoding, verify owner, exception handlers, and final cursor position with short byte fixtures in [SnapshotLayoutTest](../tests/offline/SnapshotLayoutTest.java).

[Stream reader](../src/main/java/ghidart/snapshot/DartStream.java) · [CID table](../src/main/resources/ghidart/class-ids.txt) · [Alloc and Fill](../src/main/java/ghidart/snapshot/DartClusterParser.java)

### The extra byte before a string

In the sample `app.so`, taking one byte before each string's character start (left column = RVA) shows:

```text
00015ad5   8f  60 4f 7d 59 20 00 44 00 61 00 72 00 74 00
000164c0   94  48 65 6c 6c 6f 20 44 61 72 74
```

Dropping `94` leaves `Hello Dart`. Dropping `8f` and reading little-endian 16-bit units gives `4f60` ("你"), `597d` ("好"), `" Dart"`.

In [DartStream.readUnsigned](../src/main/java/ghidart/snapshot/DartStream.java), unsigned LEB128 reads 7 bits per byte until bit 7 is set. Both prefixes are single-byte values: stripping bit 7 gives `0x0f` and `0x14`. In [DartClusterParser.readFillStrings](../src/main/java/ghidart/snapshot/DartClusterParser.java), bit 0 is the width flag and the upper bits are the code-unit count:

```text
8f → 0f →  7 code units × 2 bytes = 14 character bytes
94 → 14 → 10 code units × 1 byte  = 10 character bytes
```

Including `8f` in the string would misalign every UTF-16 character; scanning to a C NUL byte would stop at the space in line 1 or overrun into the next object in line 2. ghidart records prefix and payload separately, defining Ghidra strings strictly at `0x15ad6` and `0x164c1`.

Older inline string formats infer character width from the CID without shifting length right by 1, and some strings reside in the read-only data image with object-header lengths. Never blindly apply the prefix formula to every `??` byte across SDK versions.

### Identifying the global ObjectPool and custom engines

After Fill, `ObjectPool` objects are decoded, but which one is the global pool? The trailing **Roots** section stores well-known references in SDK order—global object pool, VM stubs, static field table, and dispatch table.

Repeated dispatch targets can be compressed via back-references; the decoder expands them to `Code` indices. After Roots, the cursor must land on the exact stream end declared by the header (for observed Dart 3.13.7 merged Shorebird snapshots, one extra `0x80` zero terminator after the dispatch table is explicitly tolerated). Alignment padding and the read-only data image follow separately. [Root layouts](../src/main/resources/ghidart/snapshot-roots.json)

Custom engines such as Shorebird may alter predefined symbol or stub counts. Instead of hardcoding indices, the parser locates the end of predefined symbols via the 256 contiguous single-character strings (`0x00`–`0xFF`), and in merged snapshots reads stub slots until the `true`/`false`/`null` API handles, cross-checking order with `LazyCompile` and `UnknownDartCode` recorded during Fill. When stub counts differ, unknown slots stay numbered; only when predefined symbol counts shift does the parser look for a sibling `libflutter.so` matching both architecture and snapshot hash to extract the engine's stub name table. [Engine stub alignment](../src/main/java/ghidart/snapshot/DartEngineStubs.java)

### Mapping Code objects to instruction addresses

Older formats store delta-encoded instruction offsets inside `Code` records; newer formats store them in `InstructionsTable` in the read-only data image. Both yield offsets relative to the instructions image.

In the sample, the instructions image starts at RVA `0x70000`; `greet` and `make` start at `0x11705c` and `0x117070` (offsets `0xa705c` and `0xa7070`), differing by `0x14` bytes (5 ARM64 instructions).

Generally, the next distinct start bounds the current payload; identical starts share one payload; the final payload runs to the declared instructions-image end. Payloads may include alignment padding.

Payload start is not always the normal entry—leading instructions may belong to the monomorphic entry. The parser validates mappings, alignment, and `Code` counts, then computes normal, unchecked, monomorphic, and exception entries, verifying every entry falls within its owning payload. [InstructionsTable](../src/main/java/ghidart/snapshot/DartInstructionsTable.java) · [Entry mapping](../src/main/java/ghidart/snapshot/DartSnapshotAnalyzer.java)

## 3. Where each decoded artifact lives in Ghidra

| Snapshot content | How it is read | Where to inspect in Ghidra |
| --- | --- | --- |
| Header, clusters, roots | Identify layout, `refId` ranges, and root roles | Console and **Analysis Status** report parsing results; root targets appear in **Dart Records** |
| Library, Class, Function | Follow `refId`s for library URI, owning class, name, signature, and `Code` | **Namespaces** organized by library/class; entries in **Functions** (`UnknownSource` when URI is missing, `Unresolved` when declarations are absent) |
| Class, Field, Type, TypeArguments, instances | Read hierarchy, field storage offsets / static field IDs, and instance slots according to target word/compression width | Class structs in **Data Type Manager**; types, instances, and initial static values in **Dart Records** (field offsets are runtime object offsets, not snapshot file offsets) |
| Code, exception entries, InstructionsTable | Link declarations and dispatch targets to verified entries; merge shared payloads | Functions created over verified ranges; secondary entries keep labels rather than splitting control flow |
| One-byte & two-byte Strings | Read inline explicit lengths or locate characters in the read-only data image (Latin-1 or UTF-16LE) | **Defined Strings** at exact character addresses with XREFs from real loads; length prefixes excluded |
| ObjectPool | Classify entries as tagged, immediate, native, or runtime-patched; retain initial values and stability; global pool identified by roots | **Library → PP** organized by pool; XREFs added only from proved machine loads; stable strings can become decompiler literals |
| Numbers, arrays, TypedData | Decode by element width and reference order, or record raw byte ranges | Decoded scalars and references in **Dart Records**; range-only payloads point back to file bytes |
| VM base objects, dispatch table, loading-unit patches | Identify built-in objects at SDK reference-table boundaries; expand dispatch indices to valid `Code`; chain parent unit tables | Logical object relations and known targets; missing deferred units stay unresolved |

`THR` points to Dart's `Thread` state: observed offsets are linked from instructions, and b4a imports can supplement known field names. [Slot views](../src/main/java/ghidart/listing/DartSlotViews.java) · [PP instruction binding](../src/main/java/ghidart/analysis/DartPoolReferences.java)

## 4. Why some objects are navigable XREFs while others live in Dart Records

Consider a string referenced both by an instance field and by an `ObjectPool` load instruction. Mixing object-graph edges into native character XREFs would pollute code cross-references with non-code records.

`DartSnapshotAnalyzer.publishSnapshot` starts a database transaction after validation, stores per-snapshot object IDs, and builds bidirectional links in [DartObjectGraph](../src/main/java/ghidart/snapshot/DartObjectGraph.java) for **Dart Records**. Code and character payloads resolve via image base + offset; native code-to-character XREFs are created only when load instruction, pool slot, and character address are all verified.

`enrich` then publishes namespaces, class struct types, and character data definitions—showing that `Frozen.text` sits at offset 8. Whether `x0` in `use` actually points to a `Frozen` cannot be determined from class tables alone; running **Dart → Analyze Functions…** propagates return evidence from `make` to apply the field type cleanly.

[Symbols](../src/main/java/ghidart/snapshot/DartSnapshotSymbols.java) · [Types](../src/main/java/ghidart/snapshot/DartSnapshotTypes.java) · [Object propagation](../src/main/java/ghidart/analysis/DartObjectUses.java)

## 5. Diagnose which L2 stage failed first

### Fill failed, yet functions still exist

Note the earliest failing cluster, CID, and stream offset in the Console and compare against the matching SDK's serialization order. Once one record's length is unknown, every subsequent `refId` would drift, so Fill stops (an already-validated split VM snapshot can still be retained).

Formats with an `InstructionsTable` header pointer can recover code ranges without walking a broken object stream (subtracting leading code-only entries whose `Code` objects were stripped before comparing counts). Any remaining uncovered region falls back to L1.

### Decoding finished, yet expected classes or fields are missing

Check **Dart Records → Raw records**. If `Function` exists, follow its owner `Class` and linked `Code`. When only one link is missing, the plugin retains the rest and reports `PARTIAL`; investigate that missing relation instead of rewriting stream decoding.

### Character address exists, yet it is absent from Defined Strings

Jump to the address to check whether user-defined data already occupies it. Independent publication conflicts are recorded as incomplete while preserving verified data; task cancellation or unhandled exceptions roll back the transaction.

### Characters and XREFs exist, yet pseudocode lacks a literal

Run **Dart → Advanced → Print Diagnostics… → Pool evidence** on the load instruction to check pool identity, slot stability, and whether the characters can be faithfully represented as a C literal.

After fixing a decoder issue, regress against both an older sample in the same format family and the triggering sample, verifying Roots end offset plus a real function's entries, fields, and strings. See [manual acceptance](GUIDE.md#4-gui-acceptance-and-comparison) and the [L2 source map](SOURCE-MAP.md#3-where-l2-stopped-or-why-decoded-objects-did-not-appear-in-ghidra).
