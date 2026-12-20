# From Flutter AOT to Ghidra Pseudocode

**English** · [简体中文](ANALYSIS.zh-CN.md)

## 1. What is Flutter AOT?

When reverse engineering a stripped native `.so`, the usual workflow starts by finding a recognizable string and following its cross-references. Trying the same thing on Flutter's `libapp.so` immediately runs into two surprises: either the string exists in the binary with zero code references, or you find the calling function and stare at the disassembly without seeing any instruction reference that string's address.

Consider a minimal example from [main.dart](../tests/fixtures/main.dart):

```dart
@pragma('vm:never-inline')
String greet(bool flag) => flag ? '你好 Dart' : 'Hello Dart';
```

Compiled to ARM64 AOT with Dart 3.13.7, the entire function is five instructions (RVAs relative to the image base):

```asm
11705c  tbnz  w1, #4, 0x117068
117060  ldr   x0, [x27, #0x5838]
117064  b     0x11706c
117068  ldr   x0, [x27, #0x5840]
11706c  ret
```

Both branches load 8 bytes into `x0` and return. Yet in the file, `'你好 Dart'` starts at `0x15ad6` and `'Hello Dart'` starts at `0x164c1`—`0x9eb` bytes apart—while the two load offsets differ by only `8`. No base value in `x27` can land on both strings directly.

We missed one level of indirection: `x27` (`R15` on x64) is Dart's **ObjectPool** pointer (`PP`). The two adjacent offsets are pool slots; the objects they point to can live anywhere.

At runtime, Flutter ships Dart code compiled Ahead-of-Time (AOT) into ELF (Android/Linux/Windows) or Mach-O (iOS/macOS) binaries. After the OS maps the image, the Dart VM deserializes the snapshot to reconstruct object references—the serialized pool records in the file do not share the in-memory layout that `PP` points to at runtime.

That is why ghidart exists: Ghidra already decodes and decompiles these instructions well, and ghidart supplies the Dart VM's ABI, snapshot structure, and pool/object links. See the [Dart VM AOT docs](https://github.com/dart-lang/sdk/blob/main/runtime/docs/README.md), [dart.cc](https://github.com/dart-lang/sdk/blob/main/runtime/vm/dart.cc), and [Snapshot Decoding](SNAPSHOT.md).

## 2. Laying out the snapshot

`greet` has two halves: its five machine instructions in the instructions image, and its method declaration, `Code` object, `ObjectPool`, and strings in the snapshot data. Answering "who uses this string?" requires both.

Snapshot data begins with a header followed by a two-pass serialization stream (**Alloc** assigns `refId`s by cluster; **Fill** populates contents and references), then a trailing **Roots** section recording well-known references such as the global `ObjectPool`, VM stubs, static field table, and dispatch table. An aligned read-only data image may follow for strings and `InstructionsTable`. See [SNAPSHOT.md](SNAPSHOT.md).

Apps may also split features into **deferred loading units** (such as `libapp.so-2.part.so` on Android). A deferred unit can be imported standalone to inspect its code, yet its snapshot references `refId`s allocated by its parent unit, so snapshot decoding needs the matching parent binary from the same build.

| Snapshot section | Recoverable facts | How it helps static analysis |
| --- | --- | --- |
| Header, Alloc, Fill, ref table, Roots | Object IDs, kinds, cross-object references, and known root identities | Maps every `refId` to the right object; missing one object shifts all later IDs |
| Instructions image, Code, InstructionsTable, exception handlers | Code ranges, normal/unchecked/monomorphic entries, and exception entries | Defines disassembly bounds and keeps multi-entry functions intact |
| Library, Class, Function, Field, Type | Retained names, declarations, hierarchy, signatures, and field layouts | Organizes namespaces and turns raw memory offsets into struct fields |
| ObjectPool, String, instances, static field table | Initial pool slot values, string text/addresses, initial static values | Connects `PP` loads to strings, constants, and initial classes |
| VM base objects, stubs, dispatch table, deferred units | Runtime helper identities, virtual dispatch targets, deferred patches | Separates runtime helpers from app logic and resolves indirect dispatch calls |
| Stack maps, source positions, arrays, TypedData, SIMD | Scalars, references, entries, or raw byte spans | Decodes constants and keeps stream alignment exact |

Two things are inherently absent from snapshots: obfuscated original identifiers (though class ownership still survives) and live runtime state (such as current values in `THR` fields, which require a debugger). See [SNAPSHOT.md §3](SNAPSHOT.md#3-where-each-decoded-artifact-lives-in-ghidra).

## 3. Connecting snapshot objects to machine code

Machine code and snapshot metadata operate on independent tracks that reinforce each other. **L1** recovers functions and ABI from machine code, **L2** decodes AOT snapshots directly inside ghidart, and **L3** imports external `b4a.json` exports.

```text
                   ELF / Mach-O mapped into Ghidra
                                  │
       Separate code addresses, data addresses, and snapshot refIds
                       ┌──────────┴──────────┐
                       ▼                     ▼
                Machine code (L1)      Program metadata
                Instructions & CFG     L2 snapshot / L3 export
                       │                     │
              Partial function discovery  Code ranges, entries, objects
                       └──────────┬──────────┘
                                  ▼
                 Reconcile function bodies and entries
                                  ▼
                   Recover physical Dart ABI per body
                                  ▼
        Bind declarations, layouts, and pool values to sites & SSA
                                  ▼
      Symbol Tree, Data Types, Listing / XREFs, Dart Records, Pseudocode
```

Never confuse a snapshot `refId` with a virtual address: `Code` record #42 maps to code only via `instructionsImageBase + instructionOffset`. Once both sides share real addresses, snapshot metadata prevents splitting multi-entry functions when calls target an `unchecked` entry, and value propagation connects return types across calls to field dereferences like `[x0, #7]`.

## 4. Why language specs and function boundaries come before decompilation

Suppose a caller passes an object in a register, the callee spills it to the stack, calls a helper, and reloads it. For the decompiler to recognize the same object across the call, it must know parameter registers, which register is the Dart stack pointer, and which registers the helper preserves.

- On **ARM64**, Dart managed code uses `x15` (`VMSP`) for its Dart stack, `x27` (`PP`), `x26` (`THR`), `x28` (`HBS`), `x21` (`GDT`), `x22` (`NULL`), and `x4` (`ARGS`), returning values in `x0` / `d0`.
- On **x64**, Dart managed code uses `R15` (`PP`), `R14` (`THR`), `R10` (`ARGS`), `R12` (`CODE_REG`), and hardware `RSP`/`RBP`, returning values in `RAX` / `XMM0`.

ghidart encodes these shared rules in its compiler specs ([AARCH64dart.cspec](../data/languages/AARCH64dart.cspec), [x64dart.cspec](../data/languages/x64dart.cspec)), recovers actual parameters and stub contracts in [DartAbiAnalyzer](../src/main/java/ghidart/analysis/DartAbiAnalyzer.java), and uses [DartPcodeInjectLibrary](../src/main/java/ghidart/analysis/DartPcodeInjectLibrary.java) only where a fixed call prototype cannot describe VM behavior (such as dynamic-arity runtime calls, caller-frame writes, or proved write-barrier masks).

By feeding accurate boundaries and calling conventions into Ghidra's native decompiler instead of replacing it, Listing, XREFs, data types, and pseudocode all share one coherent model.

## 5. Do you still need snapshot decoding when you have `b4a.json`?

L1, L2, and L3 are complementary evidence sources rather than three rigid sequential passes. With **Dart Program Analysis** enabled:

| Available inputs | Execution order | Resulting coverage |
| --- | --- | --- |
| Binary + matching `b4a.json` | L2 snapshot first, then L3 JSON | Retains snapshot object graph and dispatch tables while merging exported names, layouts, and global pool facts; falls back to exported boundaries if L2 fails |
| Binary only (readable snapshot) | L2 snapshot | Recovers function boundaries, entries, retained declarations, layouts, strings, and object relationships |
| Broken object stream, no JSON | Standalone `InstructionsTable`, then L1 machine code | Recovers function bodies and entries; missing metadata stays unknown |

In `b4a.json`, pool offsets are decimal (`0x5838` = `22584`):

```json
{"offset":22584,"kind":"tagged","stable":true,"string":2882}
{"encoding":"utf16le","content":"你好 Dart","rva":"0x15ad6"}
```

When multiple pools exist, an offset alone is insufficient—L2's pool identity, roots, and dispatch table remain essential. Conversely, if an unrecognized cluster breaks Fill (as happened with 128-bit `Int32x4` before support was added), ghidart does not guess past unknown record lengths and corrupt every subsequent `refId`; instead it falls back cleanly to the standalone `InstructionsTable` (Dart 2.16+) or L1 machine-code recovery.

## 6. Recovering two strings from the ObjectPool

Returning to `greet`, lining up the loads with snapshot/export facts clarifies every offset (RVAs in hex, `b4a` indices in decimal):

| Load instruction | PP byte offset | b4a string index | Character RVA | Text |
| --- | --- | --- | --- | --- |
| `117060` | `5838` | 2882 | `15ad6` | 你好 Dart |
| `117068` | `5840` | 3015 | `164c1` | Hello Dart |

Running **Dart → Analyze Functions…** on `greet` (L2 snapshot only) produces:

```c
DartStringRef greet(uint param_1)
{
  DartStringRef DVar1;
  if ((param_1 >> 4 & 1) == 0) {
    DVar1 = "你好 Dart";
  }
  else {
    DVar1 = "Hello Dart";
  }
  return DVar1;
}
```

Note that `flag == true` corresponds to `bit 4 == 0` here (not C's non-zero convention). Also distinguish two separate steps: defining character data and code XREFs requires only a known character location, whereas substituting a C literal in pseudocode additionally requires proving the pool slot is immutable (`stable`) and the characters are faithfully representable. Object-to-object links stay in **Dart Records** rather than polluting character XREFs.

## 7. Identical instructions with a different return type

Right next to `greet`, `make` has the exact same five-instruction pattern with offsets shifted by `0x10`:

```asm
117070  tbnz  w1, #4, 0x11707c
117074  ldr   x0, [x27, #0x5848]
117078  b     0x117080
11707c  ldr   x0, [x27, #0x5850]
117080  ret
```

Yet its source returns `const Frozen` instances rather than strings:

```dart
class Frozen {
  final Object text;
  const Frozen(this.text);
  Object readSelf() => text;
}

Frozen make(bool flag) => flag ? const Frozen('first') : const Frozen('second');
Object use(bool flag) => make(flag).text;
```

Both pool slots (`0x5848` and `0x5850`) reference instances of `Frozen`, proving `make`'s return class even though `flag` is unknown. In `use`:

```asm
1170d8  bl    0x117070         // make
1170dc  ldur  w1, [x0, #7]
1170e0  add   x1, x1, x28, lsl #32
1170e4  mov   x0, x1
```

Because heap pointers carry tag `1`, `[x0, #7]` accesses untagged offset `8` (`Frozen.text`). Because compressed pointers are enabled, `ldur w1` loads 4 bytes and `add x1, x1, x28, lsl #32` adds back the heap base (`HBS`), producing:

```c
object_Frozen = make(param_1);
return (ulong)ADJ(object_Frozen)->text_8 + (HBS << 0x20);
```

### A subtle counterexample: shared wrappers and deduplicated code

In the same binary, `Frozen.readSelf()` has a wrapper entry at `0x117084` reading `[x0, #0x1f]` (outside `Frozen`'s 12-byte layout!) before calling `0xec54c`, which is shared by 8 distinct declarations including `Frozen.get_text` and `Frozen.readSelf`. Matching receivers solely by symbol name would misattribute fields inside the wrapper. That is why [VerifyExportObjects](../tests/headless/VerifyExportObjects.java) checks both the positive field recovery in `use` and the negative rule that the wrapper entry must not receive an invalid `Frozen` receiver type.

## 8. Try it yourself

See [tests/README.md](../tests/README.md) to build fixtures and follow [GUIDE.md](GUIDE.md) to step through them in Ghidra. For L2 troubleshooting see [SNAPSHOT.md §5](SNAPSHOT.md#5-diagnose-which-l2-stage-failed-first); for source navigation see [SOURCE-MAP.md](SOURCE-MAP.md).
