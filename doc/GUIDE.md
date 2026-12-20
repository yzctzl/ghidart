# Reading a Dart Function in Ghidra

**English** · [简体中文](GUIDE.zh-CN.md)

Let's walk through `use` from the [sample fixture](../tests/fixtures/main.dart). Its source is a single line:

```dart
Object use(bool flag) => make(flag).text;
```

With only the compiled binary in hand, understanding this line requires knowing what `make` receives, what it returns, and how the immediately following memory load relates to that return value. We will first trace forward through a call, then work backward from a string literal to the instruction that loads it.

Import the sample by following the [README steps](../README.md). If you build the fixture yourself, see [how samples are generated](../tests/README.md) and locate the corresponding function addresses. On any other app, pick a call (`bl` on ARM64 or `call` on x64) followed directly by a memory load.

All addresses below come from one ARM64 build. Disassembly examples use RVAs, while Ghidra's Go To uses loaded addresses. With a headless image base of `0x100000`, `use` sits at RVA `0x1170c4` and loads at `0x2170c4` in Ghidra. For the complete disassembly and pseudocode, see the [Analysis Overview](ANALYSIS.md).

## 1. Confirm which function you are looking at

In `use`, locate `bl 0x217070`, note the call site `0x2170d8`, and double-click the target to jump to `make`. Open **Window → Functions**: here the target lands directly on the function entry. On other calls, the target may land several instructions past the entry.

Inspect the labels at the target first. When a caller has already satisfied argument checks, the Dart compiler can call the `unchecked` entry to skip redundant validation. Both entries share one machine-code body. As long as the target carries the matching entry label and lies within the same `Code` range, you do not need to create a separate function. If a call jumps into a different function body, check [function ranges and entries](SOURCE-MAP.md#2-missing-function-or-entry-inside-another-function) first—otherwise downstream parameter analysis may analyze the wrong instructions.

To search by name, open **Symbol Tree → Namespaces**. Two directories are easy to confuse:

- **Packages → UnknownSource** holds declarations with a known library owner whose library URI is unavailable; you can still browse by class and method underneath.
- **Unresolved** holds functions that have recovered code ranges without a matching declaration (`isolate` and `vm` indicate which snapshot they came from). Finding them via call-site addresses is usually faster.

### Why are there still functions when the Console says L2 failed?

Open **Dart → Analysis Status** and compare it with the source reported in the Console. `InstructionsTable` means the plugin bypassed a damaged object stream and recovered code ranges directly from the instructions table. `L1` means functions were recovered purely from machine code. In binaries containing multiple instruction images, both can appear together.

`PARTIAL` can also mean only VM objects succeeded, or part of the metadata failed to write into the database. After a failed re-run, results from an earlier successful run may remain in the database. Function count alone therefore cannot tell you which classes or strings were recovered. See [diagnosing which L2 stage failed](SNAPSHOT.md#5-diagnose-which-l2-stage-failed-first).

## 2. Trace arguments and fields across a call

Return to `0x2170d8`, place the cursor on the call instruction, and run **Dart → Analyze Functions…**. Without a selection, it targets the current function `use`. To analyze `make` at the same time, select a range covering both functions and check the selected function count shown in the dialog.

### Why do functions initially show `void` or an empty parameter list?

During import, ghidart creates functions and parses snapshots first. Inferring parameters and return values for every function requires substantial decompilation, so that step runs on demand once you select functions.

To understand the current call, the background job also prepares prototypes and return summaries for nearby callees. It reuses existing prototypes, preserves manual edits, follows at most two call hops, and caps preparation at 128 functions. After 30 seconds it stops scheduling new callees while letting any in-flight decompilation finish under the per-function timeout. The Console lists anything skipped.

Move the cursor to the callee and open **Dart → Analysis Status**:

| Status | What you can inspect next |
| --- | --- |
| *Only call and return summaries* | Callers can bind its return summary. To inspect internal field reads/writes, select it and run **Analyze Functions…** |
| *Full function analysis saved* | Full value analysis is saved. Open **Browse Dart Records** to inspect individual instructions |
| *No saved value evidence* | No records yet. If you just ran analysis, check the Console for skip, timeout, or decompilation failure reasons |

### Following arguments to the return value

At the `bl` instruction, open **Dart → Browse Dart Records** and switch to **Value chain**. Trace where `x1` (or `RDI` on x64) comes from: in this example, `use` never writes `x1` between entry and `bl`—the incoming argument to `use` passes straight through to `make`. The panel reads saved facts only; if it is empty, verify the analysis status above.

For functions with many parameters, this view lets you trace each argument's origin individually. Also watch `x4` (`R10` on x64), which carries the arguments descriptor (`ARGS`). In calls such as protobuf field registration, counting live registers carelessly can mix the arguments descriptor into logical Dart parameters.

Next inspect `make`'s return value. Place the cursor on `ret` at `0x217080`: the two branches load from `PP + 0x5848` and `PP + 0x5850`, both returned in `x0` (`RAX` on x64). Back at `0x2170dc`, the next instruction immediately dereferences `x0`. If return origins are missing, check whether the callee saved a summary before overriding it to `void`.

Return summaries record parameter positions, memory load addresses, access widths, and call origins. Only when the current prototype matches the saved summary contract can the plugin substitute caller arguments into the expression. If binding fails, check whether the prototype changed, arguments are missing, or a call-site override was applied.

### Why does a field only show a raw offset?

In `use`, run **Dart → Advanced → Print Diagnostics…** and select **Function value uses**. Look for two distinct records:

| Address | Record | Meaning |
| --- | --- | --- |
| `002170d8` | `call-result` | The call returns an instance of `Frozen` |
| `002170dc` | `field-read` | Reads field `text` from that object |

Open `Frozen` from **Browse Dart Records → Class Layout** or **Data Type Manager → Dart**. The struct field offset is `8`, while the instruction immediate is `7`—the difference of `1` is Dart's heap object tag (`kHeapObjectTag`). If a field does not appear on a class, check its superclass chain.

If the struct defines the field yet pseudocode still prints a raw offset, return to **Value chain** to inspect the base pointer's provenance. A misidentified receiver location points to an ABI issue; a correct location fed by different classes on different branches requires inspecting each path separately. See [tracing call and field issues in source](SOURCE-MAP.md#4-why-parameters-fields-or-pseudocode-still-look-wrong).

Within one basic block, if a field is written and immediately read back from the same SSA address expression with no intervening memory-clobbering operation, the analyzer propagates the written value. Because SSA distinguishes every assignment to a register, two instructions both naming `x1` only match if they refer to the same SSA version.

This propagation stops at branches, calls, or other pointers that could alias the same address. If a callee is proved to forward a parameter unchanged, the caller retains that object's layout. When reading a compressed 32-bit pointer, it stays an integer until an actual decompression operation using the heap base (`HBS` on ARM64 or `THR` heap base on x64) restores a full tagged pointer.

The panel marks multi-branch origins as `possible` (and shows legacy records as candidates until reanalyzed). Always distinguish a field's declared type from an object's exact runtime class ID (CID): a mutable field can hold a subclass or `implements` implementation, so parent types must never force virtual dispatch on member objects. When dispatch targets conflict, the panel keeps the indirect call expression.

## 3. Tracing back from a string to the instruction reading it

Now go in reverse. Open **Defined Strings** and search for `Hello Dart`. In this binary the character payload sits at `0x1164c1`. Follow **References** to `0x217068`, and in the Listing you will see `ldr x0, [PP, #0x5840]`. Neither the address nor the offset resembles `0x1164c1`—how do you verify the reference is accurate?

Check the pool shown in the **Dart Analysis** column for that load, then look up offset `0x5840` under **Library → PP**. With b4a-only imports, the application global pool lives under **PP → Export**; when snapshot decoding succeeded, browse by snapshot and pool ID. Always select the matching pool first, because different pools reuse the same offsets.

You can also open **Browse Dart Records → PP / THR** directly from the instruction or slot. If the initial object is a `Field`, you are viewing the field declaration; to find what runtime value gets written there, trace its store instructions. Object previews list references in serialization order, preserving duplicates and decoded integers. Full order appears in **Raw records** (indices there are serialization slots, not Dart `List` indices).

Follow the XREF from the load back to the character bytes—the cursor lands on `0x1164c1`. Run **Dart → Advanced → Print Diagnostics… → Full characters** to inspect encoding and length (10 one-byte characters here). The preceding byte `94` is meaningful too; see [the extra byte before strings](SNAPSHOT.md#the-extra-byte-before-a-string).

Sometimes a string appears only in Dart Records. Check whether the record has a character address: an export may supply string text without locating its bytes in the binary, so text is visible without an address for **Defined Strings**.

### Why does pseudocode still read memory when a string XREF exists?

Select the load instruction and run **Dart → Advanced → Print Diagnostics… → Pool evidence**. A pool slot can hold an initial string while remaining patchable/mutable at runtime: XREFs point to the initial string, whereas the decompiler must preserve the live memory read. Another real-world case is strings containing unpaired UTF-16 surrogates, where synthesizing a C string literal would corrupt the original code units. See [where pool slots, characters, and pseudocode literals are produced](SOURCE-MAP.md#5-tracing-a-pp-load-to-listing-xrefs-and-pseudocode).

### What are the `??` entries under THR?

**Library → THR** groups accesses by `Thread` byte offset. Two-level accesses (loading a table pointer from `THR`, then indexing into it) are identified by both offsets together. Instructions reading and writing the same coordinate share one reference target, letting you jump from reads to writes.

The `??` marker indicates that the binary file contains no backing bytes for runtime thread state—actual values only exist in a live process.

## 4. GUI acceptance and comparison

A common question is how much works without `b4a.json`. Simply deleting the JSON file and re-running L2 on a database that already imported JSON is not a valid test: names, types, and references written by JSON stay in the database.

Instead, import the same binary into two fresh databases without auto-analysis. Open **Dart → Advanced → Program Stages**: run only **Refresh Snapshot Objects…** in the first database and only **Import b4a Information…** in the second.

Select the same functions in both and run **Dart → Analyze Functions…**. On `use`, both produce `ADJ(object_Frozen)->text_8`, with the notable difference in the prologue:

```c
// Snapshot only (L2)
thr_offset_48 = *(undefined1 **)(THR + 0x48);

// b4a import only (L3)
thr_stack_limit_48 = *(undefined1 **)(THR + 0x48);
```

Only the `stack_limit` name differs. In disassembly, that load is immediately compared against the stack pointer and branches to `StackOverflowSharedWithoutFPURegs`, making its role recognizable even without layout names. Merging both sources keeps both `text_8` and `stack_limit`.

When testing another app, compare these four dimensions:

| Question | What to record |
| --- | --- |
| Is it the same function? | Primary entry, recovered body range, and call-target entry role |
| Do arguments and returns propagate across calls? | Physical register or stack slot, plus class and byte offset for field accesses |
| Does a string link back to its load? | Instruction address, pool identity, slot offset, character address, and incoming XREF |
| How does pseudocode render the value? | Compare the decompiled expression; if a literal is missing, inspect **Print Diagnostics… → Pool evidence** |

To verify import-order independence, import JSON into the first database and refresh snapshot objects in the second, then re-analyze the same functions. You can also rename a function manually before the second import to confirm user edits survive. When reporting discrepancies, include entry address, diverging instruction, **Analysis Status**, and the first relevant Console error. See [reporting issues](../README.md#reporting-issues).

### What each verification layer proves

- **Build & identity checks.** CI packages the extension and runs synthetic ARM64 and x64 suites in headless Ghidra. With local samples, `./gradlew --no-daemon verifySamples -PsamplesDir=/path/to/samples` verifies binary-to-JSON identity; checking output still requires running the analyzer.
- **Static analysis.** Headless tests invoke Ghidra's native decompiler. Across real ARM64 and x64 fixtures and open-source Flutter apps, static checks validate snapshot parsing, code ranges, PP/THR XREFs, ABI overrides, and decompiled C invariants. See the [compatibility baseline](../README.md#compatibility-and-verification).
- **UX and runtime state.** Menus, navigation, and save/reopen behavior require GUI verification. Live register state, heap contents, and native transitions require on-device checks.

## 5. Legacy databases and common display quirks

Existing databases retain their saved analysis options. If opening an older database triggers slow stack or constant analysis on large Dart functions, inspect **Analysis Options**:

- Disable generic **Stack** and enable **Dart Native Stack**, which delegates only non-Dart functions to the generic stack analyzer while letting the decompiler and Dart ABI recover Dart stack variables on demand.
- Disable **Basic Constant Reference Analyzer** (or **x86 Constant Reference Analyzer**) and enable **Dart Native References**, avoiding symbol-space exhaustion on large Dart functions.

Both distinguish Dart from native functions via saved function records. You can still run stock analyzers on single functions via **One Shot**.

### Decompiler register names

`register0x00004078` in dynamic stack expressions corresponds to entry `VMSP` (`x15` on ARM64) when Ghidra prints an unmodified stack base; focus on the computed offset added to or subtracted from it.

On ARM64, language version 1.3 names the low and high 32-bit halves of `NULL` as `NULL_LO` and `NULL_HI` (keeping physical aliases `x22` and `w22`). `CONCAT44(NULL_HI,NULL_LO)` means the decompiler reassembled both halves into a 64-bit value.

### Missing exception-handler branches in pseudocode

Exception handlers are dispatched by the VM runtime rather than by ordinary branches from the main entry. Even when the snapshot records an exception entry, decompiling from the primary entry may omit it. Look up exception entry addresses in **Analysis Status** and jump to them directly in the Listing.

## 6. Querying the same data from scripts

Scripts and MCP tools can call `DartProgramFacts.inspect(program, address, offset, limit)`. Given a call-site address, inspect `callInputs` for arguments, `sourceFacts` for saved facts at origin instructions, `callTargets` and `returnValues` for targets and returns, and `valueFlows` for stored value origins. Paginate large relation sets using the returned total count and next offset.

Use `poolValues` for initial pool objects and `referenceValues` for serialized references in order. Across objects, `records` reads L2/L3 records, `relations` queries neighboring objects and use sites, and `find` searches L2 objects by kind or root name. The UI resolves details only for the current page so shared objects with tens of thousands of references never stall navigation.

For bulk dispatch lookups, build the index once with `Index.read` and query slots with `dispatchTarget`. The analyzer creates call references only when machine code proves a complete, bounded set of dispatch slots with valid executable targets.
