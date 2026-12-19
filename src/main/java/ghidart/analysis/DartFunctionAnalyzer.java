/**
 * Discover Dart functions from machine code, without an AOT index.
 *
 * Confirmed entries and reachable direct calls are stronger evidence than a
 * scanned frame or post-terminator candidate. Candidates never cut a parent's
 * CFG: reachable internal frames are absorbed before ownership is assigned.
 * Ghidra supplies instruction semantics and follows unowned shared tails during
 * decompilation; those tails must not be assigned to one arbitrary function.
 */
package ghidart.analysis;

import ghidart.target.DartTarget;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.util.importer.MessageLog;
import ghidra.framework.options.Options;
import ghidra.program.database.function.OverlappingFunctionException;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.data.Undefined;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.listing.FlowOverride;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;
import ghidra.util.exception.InvalidInputException;
import ghidra.util.task.TaskMonitor;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayDeque;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;

/** Opt-in CFG recovery; existing function definitions remain user-controlled. */
public final class DartFunctionAnalyzer {
  static final String NAME = "Dart Machine Code Functions";
  public static final String INCOMPLETE_TAG = "Dart: incomplete CFG";
  private static final String JUMPS = "ghidart.L1.jumps.v1";
  private static final int OUTSIDE = 1;
  private static final int OWNERSHIP = 2;
  private static final int UNDECODABLE = 4;
  private static final int INDIRECT = 8;
  private static final int BUDGET = 16;
  private static final int FALLTHROUGH_ENTRY = 32;
  private String configuredEntries = "";
  private boolean scanEntries = true;

  /** A stronger source may name an entry, but only untouched L1 bodies are replaceable.
   * L2 may have renamed an ANALYSIS symbol since discovery. Match the saved body
   * and no-return state, and independently protect user/imported symbols and locals.
   */
  public static boolean ownsUnmodifiedBody(Program program,
      ghidra.program.model.listing.Function function) {
    var saved = program.getUsrPropertyManager().getStringPropertyMap("ghidart.L1.functions");
    String previous = saved == null ? null : saved.getString(function.getEntryPoint());
    if (previous == null
        || !function.getSymbol().getSource().isLowerOrEqualPriorityThan(SourceType.ANALYSIS)
        || !function.getSignatureSource().isLowerOrEqualPriorityThan(SourceType.ANALYSIS)) return false;
    for (var variable : function.getAllVariables()) {
      if (!variable.getSource().isLowerOrEqualPriorityThan(SourceType.ANALYSIS)) return false;
    }
    var body = new StringBuilder(":").append(function.hasNoReturn());
    for (var range : function.getBody()) {
      body.append(';').append(range.getMinAddress()).append('-').append(range.getMaxAddress());
    }
    return previous.endsWith(body.toString());
  }

  static boolean incomplete(ghidra.program.model.listing.Function function) {
    return function.getTags().stream()
        .anyMatch(tag -> tag.getName().equals(INCOMPLETE_TAG));
  }

  public String getName() { return NAME; }

  public boolean canAnalyze(Program program) {
    return DartTarget.supports(program);
  }

  public boolean getDefaultEnablement(Program program) {
    // The image can also contain native code. Select a managed code region.
    return false;
  }

  public void registerOptions(Options options, Program program) {
    options.registerOption(DartOptions.ENTRY_OPTION, "", null,
        "Optional confirmed database addresses (hex, separated by spaces or commas).");
    options.registerOption(DartOptions.SCAN_OPTION, true, null,
        "Find frame and post-terminator candidates inside the selected managed code region.");
  }

  public void optionsChanged(Options options, Program program) {
    configuredEntries = options.getString(DartOptions.ENTRY_OPTION, "").trim();
    scanEntries = options.getBoolean(DartOptions.SCAN_OPTION, true);
  }

  public boolean added(Program program, AddressSetView selection, TaskMonitor monitor,
      MessageLog log) throws CancelledException {
    try (var output = new DartAnalysisLog(program, log)) {
      if (ghidart.importer.B4aFacts.isImported(program)) {
        output.messages().appendMsg(getName(), "Skipped: b4a already supplies validated boundaries. Existing imported ranges were preserved.");
        return true;
      }
      return analyze(program, selection, monitor, output.messages());
    }
  }

  private boolean analyze(Program program, AddressSetView selection, TaskMonitor monitor,
      MessageLog log) throws CancelledException {
    AddressSet region = executableRegion(program, selection);
    AddressSet seeds = new AddressSet();
    if (!configuredEntries.isEmpty()) {
      for (String text : configuredEntries.split("[\\s,]+")) {
        Address entry = program.getAddressFactory().getAddress(text);
        if (entry == null || !DartTarget.of(program).aligned(entry.getOffset()) || !region.contains(entry)) {
          log.appendMsg(getName(), "Invalid confirmed entry in the selected region: " + text);
          return false;
        }
        seeds.add(entry);
      }
    }
    var functions = program.getFunctionManager().getFunctions(region, true);
    while (functions.hasNext()) {
      monitor.checkCancelled();
      seeds.add(functions.next().getEntryPoint());
    }
    recover(program, seeds, region, scanEntries, monitor, log);
    return true;
  }

  /** Explicit seeds remain useful when the caller already knows entry addresses. */
  public static void recover(Program program, AddressSetView seeds, AddressSetView selectedRegion,
      TaskMonitor monitor, MessageLog log) throws CancelledException {
    recover(program, seeds, selectedRegion, false, monitor, log);
  }

  /** Scanning supplies candidates, never authoritative function boundaries. */
  public static void recover(Program program, AddressSetView seeds, AddressSetView selectedRegion,
      boolean scan, TaskMonitor monitor, MessageLog log) throws CancelledException {
    DartTarget.of(program);
    AddressSet region = executableRegion(program, selectedRegion);
    clearJumpReferences(program, region, monitor);
    prepareInstructionSnapshots(program, region, monitor);
    var discovery = new Discovery(program, region, monitor);
    AddressSet callbackBodies = new AddressSet();
    if (scan && discovery.target == DartTarget.ARM64) {
      callbackBodies = prepareCallbackTables(program, discovery.region, monitor, log);
    }
    discovery.addEntries(seeds);
    if (scan) {
      discovery.candidates.add(switch (discovery.target) {
        case ARM64 -> scanCandidates(program, discovery.region, monitor);
        case X64 -> DartX64Entries.frames(program, discovery.region, monitor);
      });
      // Decode in one bounded official traversal instead of one command for
      // every instruction of a multi-million-instruction AOT image.
      AddressSet starts = new AddressSet(discovery.candidates);
      starts.add(seeds.intersect(discovery.region));
      var command = new DisassembleCommand(starts, discovery.region, true);
      command.enableCodeAnalysis(false);
      command.applyTo(program, monitor);
    }
    // Shared callback bodies enter through the native ABI, not __dart. Keep
    // them labeled, without promoting their prologue to a managed function.
    discovery.candidates.delete(callbackBodies);
    try {
      discovery.run(log);
    } finally {
      if (discovery.switchDecompiler != null) discovery.switchDecompiler.dispose();
    }
  }

  /** Retain validated entry addresses independently of editable display labels. */
  public static void recordEntries(Program program, AddressSetView ranges,
      java.util.Map<Address, java.util.Set<String>> entries, TaskMonitor monitor) throws CancelledException {
    var properties = program.getUsrPropertyManager();
    var roots = properties.getStringPropertyMap("ghidart.codeEntries");
    if (roots == null) {
      try {
        roots = properties.createStringPropertyMap("ghidart.codeEntries");
      } catch (ghidra.util.exception.DuplicateNameException e) {
        throw new IllegalStateException(e);
      }
    }
    for (var it = roots.getPropertyIterator(ranges); it.hasNext();) {
      monitor.checkCancelled();
      roots.remove(it.next());
    }
    for (var entry : entries.entrySet()) {
      monitor.checkCancelled();
      roots.add(entry.getKey(), String.join(",", new java.util.TreeSet<>(entry.getValue())));
    }
  }

  /** Reuse L1's CFG proof for existing L2/L3 owners without changing their bodies.
   * Unknown successors reject the proof. A runtime call followed by BRK needs
   * no Thread layout. Reopen only our automatic flags when code is patched.
   */
  public static int recoverNoReturns(Program program, AddressSetView selection,
      TaskMonitor monitor) throws CancelledException {
    var functions = new LinkedHashMap<Address, ghidra.program.model.listing.Function>();
    var region = new AddressSet();
    for (var function : program.getFunctionManager().getFunctions(selection, true)) {
      monitor.checkCancelled();
      if (function.isExternal()
          || !function.getSignatureSource().isLowerOrEqualPriorityThan(SourceType.ANALYSIS)
          || function.getSymbol().getSource() == SourceType.USER_DEFINED) continue;
      functions.put(function.getEntryPoint(), function);
      region.add(function.getBody());
    }
    if (functions.isEmpty()) return 0;
    var properties = program.getUsrPropertyManager();
    var owned = properties.getStringPropertyMap("ghidart.L1.noReturns");
    var discovery = new Discovery(program, executableRegion(program, region), monitor);
    for (var function : functions.values()) {
      boolean l1 = ownsUnmodifiedBody(program, function);
      if (!l1 && (owned == null || owned.getString(function.getEntryPoint()) == null)) continue;
      // Stronger entry evidence may reveal a returning catch path even when
      // the original L1 body did not change. Reopen both automatic proofs.
      function.setNoReturn(false);
      if (owned != null) owned.remove(function.getEntryPoint());
      if (l1) discovery.generated.add(function.getEntryPoint(), discovery.fingerprint(function));
    }
    var pending = new ArrayDeque<>(functions.keySet());
    var scheduled = new LinkedHashSet<>(functions.keySet());
    int proved = 0;
    monitor.initialize(functions.size(), "Checking Dart no-return paths");
    while (!pending.isEmpty()) {
      monitor.checkCancelled();
      Address entry = pending.removeFirst();
      scheduled.remove(entry);
      var function = functions.get(entry);
      if (function.hasNoReturn()) continue;
      monitor.setMessage("Checking Dart no-return paths at " + entry);
      Trace trace = discovery.trace(entry, function.getBody());
      monitor.increment();
      if (!trace.complete() || trace.mayReturn()) continue;
      if (owned == null) {
        try {
          owned = properties.createStringPropertyMap("ghidart.L1.noReturns");
        } catch (ghidra.util.exception.DuplicateNameException e) {
          throw new IllegalStateException(e);
        }
      }
      boolean l1 = discovery.canUpdate(function);
      function.setNoReturn(true);
      owned.add(entry, "true");
      if (l1) discovery.generated.add(entry, discovery.fingerprint(function));
      proved++;
      // A new no-return target may close a caller's last path. Revisit only
      // affected selected callers instead of rescanning the whole image.
      for (var reference : program.getReferenceManager().getReferencesTo(entry)) {
        if (!reference.getReferenceType().isFlow()) continue;
        var caller = program.getFunctionManager().getFunctionContaining(reference.getFromAddress());
        if (caller != null && functions.containsKey(caller.getEntryPoint())
            && !caller.hasNoReturn() && scheduled.add(caller.getEntryPoint())) {
          pending.add(caller.getEntryPoint());
        }
      }
    }
    return proved;
  }

  /** Revoke only our previous analysis edges, before they can influence SSA. */
  private static void clearJumpReferences(Program program, AddressSetView region,
      TaskMonitor monitor) throws CancelledException {
    var property = program.getUsrPropertyManager().getStringPropertyMap(JUMPS);
    if (property == null) return;
    var sites = property.getPropertyIterator(region);
    while (sites.hasNext()) {
      monitor.checkCancelled();
      Address site = sites.next();
      for (String text : property.getString(site).split(";")) {
        Address target = program.getAddressFactory().getAddress(text);
        if (target == null) continue;
        var reference = program.getReferenceManager().getReference(site, target, -1);
        if (reference != null && reference.getSource() == SourceType.ANALYSIS
            && reference.getReferenceType()
                == ghidra.program.model.symbol.RefType.COMPUTED_JUMP) {
          program.getReferenceManager().delete(reference);
        }
      }
      property.remove(site);
    }
  }

  /** Remove only imported instruction-snapshot undefined arrays that block decoding.
   * ELF STT_OBJECT symbols describe storage, not typed data. Keep their labels
   * and bytes, and preserve all other data definitions. No snapshot parsing or
   * external index is needed; discovery remains restricted to the selected region.
   */
  public static void prepareInstructionSnapshots(Program program, AddressSetView region,
      TaskMonitor monitor) throws CancelledException {
    for (String name : List.of(
        "_kDartVmSnapshotInstructions", "_kDartIsolateSnapshotInstructions",
        "_kDartSnapshotText")) {
      for (var symbol : program.getSymbolTable().getGlobalSymbols(name)) {
        monitor.checkCancelled();
        if (symbol.getSource() != SourceType.IMPORTED || !symbol.isPrimary()) continue;
        var data = program.getListing().getDefinedDataAt(symbol.getAddress());
        if (data != null && Undefined.isUndefinedArray(data.getDataType())
            && region.intersects(data.getMinAddress(), data.getMaxAddress())) {
          program.getListing().clearCodeUnits(
              data.getMinAddress(), data.getMaxAddress(), false, monitor);
        }
      }
    }
  }

  /** Recognize the SDK's PC-keyed callback table, not arbitrary indirect jumps.
   * SDK 3.9.2 and 3.13.3 both emit ADR x9,self; B shared for each entry.
   * The shared body differs between SDK versions. Its native stack prologue
   * supports identification, but does not prove its ABI or runtime target.
   */
  private static AddressSet prepareCallbackTables(Program program, AddressSet region,
      TaskMonitor monitor, MessageLog log) throws CancelledException {
    AddressSet bodies = new AddressSet();
    AddressSet tables = new AddressSet();
    int count = 0;
    long entries = 0;
    for (var range : new AddressSet(region)) {
      long first = (range.getMinAddress().getOffset() + 3) & ~3L;
      for (Address start = range.getMinAddress().getNewAddress(first);
          start.compareTo(range.getMaxAddress()) <= 0; start = start.add(4)) {
        monitor.checkCancelled();
        Address body = callbackTarget(program, region, start);
        if (body == null || body.compareTo(start) <= 0) continue;
        // Never accept a valid suffix of a damaged or partially selected table.
        // Check preceding bytes even when they lie outside the selection.
        try {
          Address previous = start.subtract(8);
          if (program.getMemory().getInt(previous) == 0x10000009) continue;
          int branch = program.getMemory().getInt(previous.add(4));
          if ((branch & 0xfc000000) == 0x14000000
              && previous.add(4).add(((long) (branch << 6) >> 6) * 4).equals(body)) continue;
        } catch (MemoryAccessException | ghidra.program.model.address.AddressOutOfBoundsException ignored) {
          // A table can begin at the first mapped address.
        }
        long length = body.subtract(start);
        // Require several independent PC keys. No page size, SDK version or
        // platform-specific number of callbacks is built into the recognizer.
        if (length < 64 || length % 8 != 0 || !region.contains(start, body.add(3))) continue;
        Address end = body.subtract(1);
        var nextData = program.getListing().getDefinedDataAfter(start);
        if (program.getListing().getDefinedDataContaining(start) != null) continue;
        if (nextData != null && nextData.getMinAddress().compareTo(end) <= 0) continue;
        if (program.getFunctionManager().getFunctionsOverlapping(
            new AddressSet(start, end)).hasNext()) continue;
        boolean valid = hasNativeCallbackPrologue(program, body);
        for (Address row = start; valid && row.compareTo(body) < 0; row = row.add(8)) {
          monitor.checkCancelled();
          valid = body.equals(callbackTarget(program, region, row));
        }
        if (!valid) continue;
        AddressSet table = new AddressSet(start, end);
        AddressSet starts = new AddressSet();
        for (Address row = start; row.compareTo(body) < 0; row = row.add(8)) {
          monitor.checkCancelled();
          starts.add(row);
          callbackLabel(program, row, "dart_ffi_callback_");
        }
        var command = new DisassembleCommand(starts, table, false);
        command.enableCodeAnalysis(false);
        command.applyTo(program, monitor);
        callbackLabel(program, body, "dart_ffi_callback_shared_");
        program.getBookmarkManager().setBookmark(start, BookmarkType.INFO, "Dart FFI callbacks",
            (length / 8) + " PC-keyed native entries; shared body at " + body
                + ". Runtime callback targets and native ABI are not inferred.");
        tables.add(table);
        bodies.add(body);
        count++;
        entries += length / 8;
        start = end.subtract(3);
      }
    }
    // Exclude table bytes from managed CFG discovery, without resolving any
    // indirect successor or assigning shared code to an arbitrary entry.
    region.delete(tables);
    if (count != 0) {
      log.appendMsg("Dart Machine Code Functions", "Structural FFI callback tables " + count
          + "; native entries " + entries + "; shared bodies " + bodies.getNumAddresses()
          + ". Labeled separately; runtime targets and shared-body CFG remain unresolved.");
    }
    return bodies;
  }

  private static Address callbackTarget(Program program, AddressSetView region, Address row) {
    if (!region.contains(row, row.add(7))) return null;
    try {
      if (program.getMemory().getInt(row) != 0x10000009) return null; // ADR x9, self.
      int branch = program.getMemory().getInt(row.add(4));
      if ((branch & 0xfc000000) != 0x14000000) return null; // B, never BL.
      Address target = row.add(4).add(((long) (branch << 6) >> 6) * 4);
      return region.contains(target) ? target : null;
    } catch (MemoryAccessException | ghidra.program.model.address.AddressOutOfBoundsException e) {
      return null;
    }
  }

  private static boolean hasNativeCallbackPrologue(Program program, Address body) {
    try {
      // SDKs save LR alongside THR or FP on the native stack. The rest of the
      // body changes across versions and is deliberately left to normal analysis.
      return (program.getMemory().getInt(body) & ~31) == (0xa9bf7bfa & ~31);
    } catch (MemoryAccessException e) {
      return false;
    }
  }

  private static void callbackLabel(Program program, Address address, String prefix) {
    try {
      program.getSymbolTable().createLabel(address, prefix + address, SourceType.ANALYSIS);
    } catch (InvalidInputException e) {
      throw new IllegalStateException(e);
    }
  }

  private record Trace(AddressSet body, AddressSet calls, int failure, boolean mayReturn) {
    boolean complete() {
      return failure == 0;
    }
  }

  /** Per-analysis graph; only output provenance persists in the database. */
  private static final class Discovery {
    private final Program program;
    private final AddressSet region;
    private final TaskMonitor monitor;
    private final boolean hasExistingFunctions;
    private final ghidra.program.model.util.StringPropertyMap generated;
    private final LinkedHashSet<Address> entries = new LinkedHashSet<>();
    private final ArrayDeque<Address> pending = new ArrayDeque<>();
    private final LinkedHashSet<Address> scheduled = new LinkedHashSet<>();
    private final LinkedHashSet<Address> noReturns = new LinkedHashSet<>();
    private final AddressSet candidates = new AddressSet();
    private final AddressSet checkedEntries = new AddressSet();
    private final AddressSet switchBranches = new AddressSet();
    private final java.util.HashSet<Address> triedSwitches = new java.util.HashSet<>();
    private ghidra.app.decompiler.DecompInterface switchDecompiler;
    private long switchNanos;
    private int recoveredSwitches;
    private final LinkedHashMap<Address, Trace> traces = new LinkedHashMap<>();

    private final DartTarget target;

    Discovery(Program program, AddressSet region, TaskMonitor monitor) {
      target = DartTarget.of(program);
      this.program = program;
      this.region = region;
      this.monitor = monitor;
      hasExistingFunctions = program.getFunctionManager().getFunctionCount() != 0;
      var properties = program.getUsrPropertyManager();
      var previous = properties.getStringPropertyMap("ghidart.L1.functions");
      try {
        generated = previous != null ? previous
            : properties.createStringPropertyMap("ghidart.L1.functions");
      } catch (ghidra.util.exception.DuplicateNameException e) {
        throw new IllegalStateException(e);
      }
    }

    void addEntries(AddressSetView addresses) throws CancelledException {
      var iterator = addresses.getAddresses(true);
      while (iterator.hasNext()) {
        monitor.checkCancelled();
        Address entry = iterator.next();
        if (region.contains(entry) && target.aligned(entry.getOffset()) && entries.add(entry)) {
          schedule(entry);
        }
      }
    }

    private void schedule(Address entry) {
      if (scheduled.add(entry)) {
        pending.add(entry);
      }
    }

    private void observe(Address entry, Trace trace) {
      traces.put(entry, trace);
      if (trace.complete() && !trace.mayReturn() && entries.contains(entry)
          && noReturns.add(entry)) {
        // A proved trap/no-return callee invalidates its callers' previous
        // fallthrough, including any false absorption of the next function.
        for (var item : traces.entrySet()) {
          if (entries.contains(item.getKey()) && item.getValue().calls().contains(entry)) {
            schedule(item.getKey());
          }
        }
      }
    }

    private void scanAfterNoReturns() {
      for (Address noReturn : noReturns) {
        var references = program.getReferenceManager().getReferencesTo(noReturn);
        while (references.hasNext()) {
          var reference = references.next();
          if (reference.getReferenceType().isCall()) {
            Address next = reference.getFromAddress().add(4);
            if (region.contains(next, next.add(3))) {
              try {
                int word = program.getMemory().getInt(next);
                // A no-return sentinel is not the next function. The normal
                // terminal scan already resumes after trap/alignment padding.
                if (word != 0 && word != 0xd503201f
                    && (word & 0xffe0001f) != 0xd4200000) candidates.add(next);
              } catch (MemoryAccessException ignored) {
                // The selected region may have become unreadable.
              }
            }
          }
        }
      }
    }

    void run(MessageLog log) throws CancelledException {
      // SDK monomorphic entries branch back to a THR miss trampoline and
      // otherwise fall into the unchecked entry. The payload start is not
      // itself a Dart method entry. Prove the whole shape before splitting it.
      AddressSet misses = new AddressSet();
      var scanned = candidates.getAddresses(true);
      while (scanned.hasNext()) {
        monitor.checkCancelled();
        Address checked = scanned.next();
        Address normal = target == DartTarget.ARM64 ? checkedEntry(checked) : null;
        if (normal != null) {
          checkedEntries.add(checked);
          AddressSet pair = new AddressSet(checked);
          pair.add(normal);
          addEntries(pair);
          misses.add(checked.subtract(8));
        }
      }
      candidates.delete(misses);
      int previousEntries;
      do {
        previousEntries = entries.size();
        while (!pending.isEmpty()) {
          monitor.checkCancelled();
          Address entry = pending.removeFirst();
          scheduled.remove(entry);
          var existing = program.getFunctionManager().getFunctionAt(entry);
          if (existing != null && !canUpdate(existing)) {
            addEntries(callsIn(existing.getBody()));
          } else {
            Trace trace = resolveSwitches(entry, trace(entry));
            observe(entry, trace);
            // A confirmed entry proves reachable instructions even if a later
            // indirect edge remains unknown. Their direct calls are evidence.
            addEntries(trace.calls());
          }
        }
        if (target == DartTarget.ARM64) scanAfterNoReturns();
        // Do not re-walk every suffix/internal frame of an already traversed
        // CFG. A later direct call still promotes that entry and reopens it.
        AddressSet covered = new AddressSet();
        for (var item : traces.entrySet()) {
          if (entries.contains(item.getKey())) {
            covered.add(item.getValue().body());
          }
        }
        var iterator = candidates.getAddresses(true);
        while (iterator.hasNext()) {
          monitor.checkCancelled();
          Address entry = iterator.next();
          if (!entries.contains(entry) && !covered.contains(entry)) {
            if (requiresCallerFrame(entry)) {
              continue;
            }
            Address tail = target == DartTarget.ARM64 ? allocationThunk(entry) : null;
            if (tail != null) addEntries(new AddressSet(tail));
            Trace trace = resolveSwitches(entry, trace(entry));
            traces.put(entry, trace);
            if (usable(entry, trace)) {
              covered.add(trace.body());
              addEntries(trace.calls());
            }
          }
        }
      } while (!pending.isEmpty() || previousEntries != entries.size());

      // Recompute with settled direct-call boundaries; discovery order cannot
      // make the same explicit tail jump swallow a function in one run only.
      AddressSet owned = new AddressSet();
      var existing = program.getFunctionManager().getFunctions(region, true);
      while (existing.hasNext()) {
        owned.add(existing.next().getBody());
      }
      for (Address entry : entries) {
        var function = program.getFunctionManager().getFunctionAt(entry);
        if (function == null || canUpdate(function)) {
          Trace trace = trace(entry);
          traces.put(entry, trace);
          owned.add(trace.body());
        }
      }
      AddressSet interiors = new AddressSet();
      for (var item : traces.entrySet()) {
        if (!entries.contains(item.getKey()) && usable(item.getKey(), item.getValue())
            && !owned.contains(item.getKey())) {
          AddressSet nested = item.getValue().body().intersect(candidates);
          nested.delete(item.getKey(), item.getKey());
          interiors.add(nested);
        }
      }
      var accepted = new LinkedHashMap<Address, AddressSet>();
      int unresolved = 0;
      int internal = 0;
      for (var item : traces.entrySet()) {
        Address entry = item.getKey();
        if (!entries.contains(entry) && (owned.contains(entry) || interiors.contains(entry))) {
          internal++;
          continue;
        }
        if (!usable(entry, item.getValue())) {
          unresolved++;
          continue;
        }
        accepted.put(entry, item.getValue().body());
      }
      AddressSet claimed = new AddressSet();
      AddressSet shared = new AddressSet();
      for (AddressSet body : accepted.values()) {
        shared.add(claimed.intersect(body));
        claimed.add(body);
      }
      int created = 0;
      int partial = 0;
      for (var item : accepted.entrySet()) {
        monitor.checkCancelled();
        Address entry = item.getKey();
        AddressSet body = item.getValue().subtract(shared);
        var previous = program.getFunctionManager().getFunctionAt(entry);
        boolean conflict = previous != null && !canUpdate(previous);
        var overlaps = program.getFunctionManager().getFunctionsOverlapping(body);
        while (overlaps.hasNext()) {
          conflict |= !overlaps.next().getEntryPoint().equals(entry);
        }
        if (!body.contains(entry) || conflict) {
          unresolved++;
          continue;
        }
        // Finish cancellable proof work before publishing a new function.
        boolean tailCalls = target == DartTarget.ARM64 && traces.get(entry).complete()
            && threadTails(item.getValue());
        monitor.checkCancelled();
        try {
          // Do not use CreateFunctionCmd: its thunk inference can create an
          // unvalidated target. Shared instructions stay decoded and unowned;
          // the native decompiler follows them in each caller's frame context.
          var function = previous;
          if (function == null) {
            function = program.getFunctionManager().createFunction(
                null, entry, body, SourceType.ANALYSIS);
          } else {
            function.setBody(body);
          }
          if (traces.get(entry).complete()) {
            function.setNoReturn(!traces.get(entry).mayReturn());
          }
          if (checkedEntries.contains(entry)) {
            function.addTag("Dart: checked entry");
          }
          if (tailCalls) {
            var instructions = program.getListing().getInstructions(item.getValue(), true);
            while (instructions.hasNext()) {
              var instruction = instructions.next();
              if (instruction.getFlowType().isComputed() && instruction.getFlowType().isJump()
                  && !switchBranches.contains(instruction.getAddress())
                  && instruction.getFlowOverride() == FlowOverride.NONE) {
                instruction.setFlowOverride(FlowOverride.CALL_RETURN);
              }
            }
          }
          if (!traces.get(entry).complete()) {
            function.addTag(INCOMPLETE_TAG);
            program.getBookmarkManager().setBookmark(entry, BookmarkType.WARNING, "Dart CFG",
                "Unresolved indirect successor; this function's CFG is incomplete.");
            partial++;
          } else {
            function.removeTag(INCOMPLETE_TAG);
            var bookmark = program.getBookmarkManager().getBookmark(
                entry, BookmarkType.WARNING, "Dart CFG");
            if (bookmark != null) program.getBookmarkManager().removeBookmark(bookmark);
          }
          generated.add(entry, fingerprint(function));
          if (previous == null) {
            created++;
          }
        } catch (InvalidInputException | OverlappingFunctionException e) {
          unresolved++;
        }
      }
      log.appendMsg("Dart Machine Code Functions", "Created " + created + "; internal candidates "
          + internal + "; partial CFG " + partial + "; unresolved/conflicting " + unresolved + "; shared bytes "
          + shared.getNumAddresses() + "; native switches " + recoveredSwitches + "; proved no-return " + noReturns.size() + ". No snapshot or b4a index was read.");
    }

    /** Only revise our untouched output. Names, signatures, bodies or no-return
     * edits made by the user/importer revoke ownership of that function.
     */
    private boolean canUpdate(ghidra.program.model.listing.Function function) {
      return function.getSymbol().getSource().isLowerOrEqualPriorityThan(SourceType.ANALYSIS)
          && function.getSignatureSource().isLowerOrEqualPriorityThan(SourceType.ANALYSIS)
          && fingerprint(function).equals(generated.getString(function.getEntryPoint()));
    }

    private String fingerprint(ghidra.program.model.listing.Function function) {
      var value = new StringBuilder(function.getName()).append(':').append(function.hasNoReturn());
      for (var range : function.getBody()) {
        value.append(';').append(range.getMinAddress()).append('-').append(range.getMaxAddress());
      }
      return value.toString();
    }

    private AddressSet callsIn(AddressSetView body) throws CancelledException {
      AddressSet calls = new AddressSet();
      var instructions = program.getListing().getInstructions(body, true);
      while (instructions.hasNext()) {
        monitor.checkCancelled();
        Instruction instruction = instructions.next();
        if (region.contains(instruction.getAddress())) {
          collectCalls(instruction, calls);
        }
      }
      return calls;
    }

    private Trace trace(Address entry) throws CancelledException {
      return trace(entry, null);
    }

    private Trace trace(Address entry, AddressSetView boundary) throws CancelledException {
      AddressSet body = new AddressSet();
      AddressSet calls = new AddressSet();
      var work = new ArrayDeque<Address>();
      work.add(entry);
      // VM exception dispatch has no ordinary branch from the primary entry.
      // Retained catch entries can still return from this same function.
      if (boundary != null) {
        var roots = program.getUsrPropertyManager().getStringPropertyMap("ghidart.codeEntries");
        if (roots != null) {
          for (var it = roots.getPropertyIterator(boundary); it.hasNext();) work.add(it.next());
        }
        // Compatibility with databases published before entry facts existed.
        var labels = program.getSymbolTable().getSymbols(boundary,
            ghidra.program.model.symbol.SymbolType.LABEL, true);
        for (var symbol : labels) {
          if (symbol.getName().startsWith("entry_catch_")
              || symbol.getName().startsWith("entry_exception_")
              || symbol.getName().startsWith("dart_catch_entry_")) work.add(symbol.getAddress());
        }
      }
      int failure = 0;
      boolean mayReturn = false;
      int count = 0;
      while (!work.isEmpty()) {
        monitor.checkCancelled();
        Address address = work.removeFirst();
        if (body.contains(address)) {
          continue;
        }
        if (++count > 100000) {
          return new Trace(body, calls, failure | BUDGET, true);
        }
        if (!target.aligned(address.getOffset()) || !region.contains(address)
            || boundary != null && !boundary.contains(address)) {
          failure |= OUTSIDE;
          continue;
        }
        var owner = hasExistingFunctions
            ? program.getFunctionManager().getFunctionContaining(address) : null;
        if (!address.equals(entry) && (entries.contains(address)
            || owner != null && owner.getEntryPoint().equals(address))) {
          failure |= FALLTHROUGH_ENTRY;
          mayReturn = true;
          continue;
        }
        if (owner != null && !owner.getEntryPoint().equals(entry)) {
          failure |= OWNERSHIP;
          continue;
        }
        Instruction instruction = program.getListing().getInstructionAt(address);
        if (instruction == null && boundary == null) {
          var command = new DisassembleCommand(address,
              new AddressSet(address, region.getRangeContaining(address).getMaxAddress()), false);
          command.enableCodeAnalysis(false);
          command.applyTo(program, monitor);
          instruction = program.getListing().getInstructionAt(address);
        }
        if (instruction == null) {
          failure |= UNDECODABLE;
          continue;
        }
        if (!region.contains(address, instruction.getMaxAddress())
            || boundary != null && !boundary.contains(address, instruction.getMaxAddress())) {
          failure |= OUTSIDE;
          continue;
        }
        body.add(instruction.getMinAddress(), instruction.getMaxAddress());
        var flow = instruction.getFlowType();
        boolean trap = switch (target) {
          case ARM64 -> instruction.getMnemonicString().equalsIgnoreCase("brk");
          case X64 -> instruction.getMnemonicString().equals("INT3");
        };
        if (flow.isJump() && !trap) {
          if ((flow.isComputed() && !switchBranches.contains(address))
              || instruction.getFlows().length == 0) {
            failure |= INDIRECT;
          } else {
            for (Address target : instruction.getFlows()) {
              if (target.equals(entry) || (!entries.contains(target)
                  && (!hasExistingFunctions
                      || program.getFunctionManager().getFunctionAt(target) == null))) {
                work.add(target);
              } else if (!noReturns.contains(target)) {
                var callee = program.getFunctionManager().getFunctionAt(target);
                mayReturn |= callee == null || !callee.hasNoReturn();
              }
            }
          }
        }
        // SDK Stop/Breakpoint terminates generated Dart paths, including the
        // sentinel after a runtime call that must not return. Ghidra models a
        // debugger-resumable BRK with fallthrough; that is wrong for AOT CFG.
        mayReturn |= flow.isTerminal() && !flow.isJump() && !flow.isCall() && !trap;
        collectCalls(instruction, calls);
        boolean noReturn = false;
        if (flow.isCall() && instruction.getFlows().length == 1) {
          var callee = program.getFunctionManager().getFunctionAt(instruction.getFlows()[0]);
          noReturn = noReturns.contains(instruction.getFlows()[0])
              || (callee != null && callee.hasNoReturn());
        }
        // CALL_RETURN is a tail call, not proof that the target cannot return.
        mayReturn |= flow.isCall() && flow.isTerminal() && !noReturn;
        if (!trap && !noReturn && instruction.getFallThrough() != null) {
          work.add(instruction.getFallThrough());
        }
      }
      if (target == DartTarget.ARM64 && (failure & ~(INDIRECT | FALLTHROUGH_ENTRY)) == 0) {
        // Only a stack-neutral prefix can fall into a separately known entry.
        if (frameFree(body)) {
          failure &= ~FALLTHROUGH_ENTRY;
        }
        if ((failure & INDIRECT) != 0 && threadTails(body)) {
          failure &= ~INDIRECT;
          mayReturn = true;
        }
      }
      return new Trace(body, calls, failure, mayReturn);
    }

    /** Reuse the official switch engine before weak entries acquire ownership.
     * An UndefinedFunction is a decompiler view, not a database mutation. Only
     * complete tables inside the selected code region become flow facts; no
     * pattern, object-pool layout or application addresses are duplicated here.
     */
    private Trace resolveSwitches(Address entry, Trace trace) throws CancelledException {
      if (trace.failure() != INDIRECT || !usable(entry, trace)
          || !triedSwitches.add(entry) || switchNanos >= 60_000_000_000L) {
        return trace;
      }
      if (switchDecompiler == null) {
        switchDecompiler = new ghidra.app.decompiler.DecompInterface();
        new ghidra.app.plugin.core.analysis.SwitchAnalysisDecompileConfigurer(program)
            .configure(switchDecompiler);
        // The official switch pass requests tables only. Finite SSA choices
        // additionally need its syntax tree; retain the same analysis options.
        switchDecompiler.toggleSyntaxTree(true);
        if (!switchDecompiler.openProgram(program)) {
          switchNanos = Long.MAX_VALUE;
          return trace;
        }
      }
      var candidate = new ghidra.util.UndefinedFunction(program, entry);
      candidate.setBody(trace.body());
      long started = System.nanoTime();
      var result = switchDecompiler.decompileFunction(candidate, 5, monitor);
      switchNanos += System.nanoTime() - started;
      monitor.checkCancelled();
      if (!result.decompileCompleted() || result.getHighFunction() == null) {
        return trace;
      }
      boolean changed = false;
      var jumps = new LinkedHashMap<Address, java.util.Set<Address>>();
      for (var table : result.getHighFunction().getJumpTables()) {
        Address[] targets = table.getCases();
        if (targets != null && targets.length != 0) {
          jumps.put(table.getSwitchAddress(), new LinkedHashSet<>(List.of(targets)));
        }
      }
      // Constant address selections need not form a table. Reuse the same SSA
      // evaluator as the value-use index; unknown PHI inputs reject the entire
      // set. No pool bytes, instruction patterns or partial target guesses.
      DartSsaValues.jumpTargets(program, candidate, result.getHighFunction(), monitor)
          .forEach(jumps::putIfAbsent);
      for (var jump : jumps.entrySet()) {
        Address branch = jump.getKey();
        var targets = jump.getValue();
        if (!trace.body().contains(branch) || targets.isEmpty()) continue;
        AddressSet destinations = new AddressSet();
        boolean valid = true;
        for (Address target : targets) {
          valid &= this.target.aligned(target.getOffset()) && region.contains(target);
          var owner = hasExistingFunctions
              ? program.getFunctionManager().getFunctionContaining(target) : null;
          valid &= owner == null || owner.getEntryPoint().equals(entry);
          destinations.add(target);
        }
        for (var reference : program.getReferenceManager().getFlowReferencesFrom(branch)) {
          valid &= destinations.contains(reference.getToAddress());
        }
        if (!valid) continue;
        var decode = new DisassembleCommand(destinations, region, true);
        decode.enableCodeAnalysis(false);
        decode.applyTo(program, monitor);
        monitor.checkCancelled();
        for (Address target : targets) {
          valid &= program.getListing().getInstructionAt(target) != null;
        }
        if (!valid) continue;
        var references = program.getReferenceManager();
        var added = new java.util.ArrayList<ghidra.program.model.symbol.Reference>();
        for (Address target : targets) {
          // Do not claim or remove an existing user/loader flow fact.
          if (references.getReference(branch, target, -1) == null) {
            added.add(references.addMemoryReference(branch, target,
                ghidra.program.model.symbol.RefType.COMPUTED_JUMP, SourceType.ANALYSIS, -1));
          }
        }
        switchBranches.add(branch);
        boolean accepted = false;
        try {
          // An SSA target is not a function-boundary proof. Admit it only when
          // the expanded CFG satisfies complete ownership checks.
          boolean complete = trace(entry).complete();
          if (complete && !added.isEmpty()) {
            var property = program.getUsrPropertyManager().getStringPropertyMap(JUMPS);
            if (property == null) {
              try {
                property = program.getUsrPropertyManager().createStringPropertyMap(JUMPS);
              } catch (ghidra.util.exception.DuplicateNameException e) {
                throw new IllegalStateException(e);
              }
            }
            property.add(branch, String.join(";",
                added.stream().map(r -> r.getToAddress().toString()).toList()));
          }
          accepted = complete;
        } finally {
          if (!accepted) {
            for (var reference : added) references.delete(reference);
            switchBranches.delete(branch, branch);
          }
        }
        if (!accepted) continue;
        recoveredSwitches++;
        changed = true;
      }
      if (changed) {
        switchDecompiler.flushCache();
        return trace(entry);
      }
      return trace;
    }

    private boolean usable(Address entry, Trace trace) {
      // Keep known functions visible when only a successor is unresolved, but
      // never report that CFG as complete. An unreferenced partial candidate
      // additionally needs the SDK's concrete managed-frame evidence.
      return trace.complete() || (trace.failure() == INDIRECT
          && (entries.contains(entry) || isFrame(entry)));
    }

    private boolean isFrame(Address entry) {
      if (target == DartTarget.X64) return candidates.contains(entry);
      var range = region.getRangeContaining(entry);
      if (range == null || range.getMaxAddress().subtract(entry) < 7) {
        return false;
      }
      try {
        int next = program.getMemory().getInt(entry.add(4));
        return program.getMemory().getInt(entry) == 0xa9bf79fd
            && (next == 0xaa0f03fd || next == 0x910001fd);
      } catch (MemoryAccessException e) {
        return false;
      }
    }

    /** assembler_arm64.cc: GenerateMonomorphicCheckedEntryJIT/AOT. */
    private Address checkedEntry(Address entry) {
      var range = region.getRangeContaining(entry);
      if (range == null || entry.subtract(range.getMinAddress()) < 8
          || range.getMaxAddress().subtract(entry) < 15) {
        return null;
      }
      var listing = program.getListing();
      var loadMiss = listing.getInstructionAt(entry.subtract(8));
      var miss = listing.getInstructionAt(entry.subtract(4));
      var header = listing.getInstructionAt(entry);
      if (loadMiss == null || miss == null || header == null) {
        return null;
      }
      if (!miss.getMnemonicString().equalsIgnoreCase("br") || !register(miss, 0, "x16")
          || DartRuntimeCalls.threadLoad(program, List.of(loadMiss), "x16") == null) {
        return null;
      }
      boolean receiver = false;
      long displacement = 0;
      for (Object object : header.getOpObjects(1)) {
        if (object instanceof ghidra.program.model.lang.Register value) {
          if (!value.getBaseRegister().equals(program.getRegister("x0"))) {
            return null;
          }
          receiver = true;
        } else if (object instanceof ghidra.program.model.scalar.Scalar value) {
          displacement = value.getSignedValue();
        }
      }
      if (!receiver || !register(header, 0, "x16")) {
        return null;
      }

      // Older LoadClassId reads the 16-bit CID directly. Newer code extracts
      // 20 bits from the header. Both compare the tagged CID with x5 and
      // branch to the same proved THR miss trampoline.
      int compareOffset = 4;
      if (!(header.getMnemonicString().equalsIgnoreCase("ldurh") && displacement == 1)) {
        if (!header.getMnemonicString().equalsIgnoreCase("ldur") || displacement != -1
            || range.getMaxAddress().subtract(entry) < 19) {
          return null;
        }
        var cid = listing.getInstructionAt(entry.add(4));
        if (cid == null || !cid.getMnemonicString().equalsIgnoreCase("ubfx")
            || !register(cid, 0, "x16") || !register(cid, 1, "x16")
            || cid.getScalar(2) == null || cid.getScalar(2).getUnsignedValue() != 12
            || cid.getScalar(3) == null || cid.getScalar(3).getUnsignedValue() != 20) {
          return null;
        }
        compareOffset = 8;
      }
      var compare = listing.getInstructionAt(entry.add(compareOffset));
      var branch = listing.getInstructionAt(entry.add(compareOffset + 4));
      if (compare == null || branch == null
          || !compare.getMnemonicString().equalsIgnoreCase("cmp")
          || !register(compare, 0, "x5") || !register(compare, 1, "x16")
          || !branch.getMnemonicString().equalsIgnoreCase("b.ne")
          || branch.getFlows().length != 1
          || !branch.getFlows()[0].equals(entry.subtract(8))) {
        return null;
      }
      boolean tagged = false;
      for (Object object : compare.getOpObjects(1)) {
        if (object instanceof ghidra.program.model.scalar.Scalar value) {
          tagged = value.getUnsignedValue() == 1;
        }
      }
      try {
        // The composite shifted operand has no getRegister/getScalar result.
        // Check the encoded shift kind as well as the observed shift amount.
        return tagged && (program.getMemory().getInt(compare.getAddress()) & 0x00c00000) == 0
            ? entry.add(compareOffset + 8) : null;
      } catch (MemoryAccessException e) {
        return null;
      }
    }

    private boolean register(Instruction instruction, int operand, String name) {
      boolean found = false;
      for (Object object : instruction.getOpObjects(operand)) {
        if (object instanceof ghidra.program.model.lang.Register value) {
          if (!value.getBaseRegister().equals(program.getRegister(name))) {
            return false;
          }
          found = true;
        }
      }
      return found;
    }

    /** A cold/exception block can restore an already established FP without
     * any incoming machine-code edge. It is not an independent entry merely
     * because it follows RET/B. Explicit calls/seeds take precedence; weak
     * candidates must not consume a frame that they have not established.
     */
    private boolean requiresCallerFrame(Address entry) throws CancelledException {
      if (target == DartTarget.X64 || isFrame(entry)) {
        return false;
      }
      var frame = program.getRegister("x29");
      var pending = new ArrayDeque<Address>();
      var seen = new java.util.HashSet<Address>();
      pending.add(entry);
      while (!pending.isEmpty() && seen.size() < 256) {
        monitor.checkCancelled();
        Address cursor = pending.removeFirst();
        if (!seen.add(cursor) || !region.contains(cursor)
            || !cursor.equals(entry) && entries.contains(cursor)) continue;
        // Frameless fast paths may enter a real frame only in their cold
        // boxing/throw path. Saving FP there is not an inherited-frame read.
        if (isFrame(cursor)) continue;
        var instruction = program.getListing().getInstructionAt(cursor);
        if (instruction == null) continue;
        boolean established = false;
        for (var op : instruction.getPcode()) {
          for (int i = 0; i < op.getNumInputs(); i++) {
            // Saving the caller's FP as a value is normal EnterFrame behavior;
            // using it to address a local/restore VMSP needs an inherited frame.
            if (op.getOpcode() == PcodeOp.STORE && i == 2) continue;
            var input = op.getInput(i);
            if (input.isRegister() && input.getAddress().equals(frame.getAddress())) return true;
          }
          var output = op.getOutput();
          established |= output != null && output.isRegister()
              && output.getAddress().equals(frame.getAddress());
        }
        if (established) continue;
        if (instruction.getFlowType().isJump()) {
          for (Address target : instruction.getFlows()) pending.add(target);
        }
        if (instruction.getFallThrough() != null) pending.add(instruction.getFallThrough());
      }
      return false;
    }

    private Address allocationThunk(Address entry) throws CancelledException {
      Address cursor = entry;
      ghidra.program.model.lang.Register materialized = null;
      for (int count = 0; count < 8; count++) {
        monitor.checkCancelled();
        Instruction instruction = program.getListing().getInstructionAt(cursor);
        if (instruction == null) {
          return null;
        }
        var flow = instruction.getFlowType();
        if (flow.isJump()) {
          Address[] targets = instruction.getFlows();
          if (materialized == null || flow.isComputed() || flow.isConditional()
              || targets.length != 1 || !region.contains(targets[0])) {
            return null;
          }
          return allocationHelper(targets[0], materialized) ? targets[0] : null;
        }
        if (flow.isCall() || flow.isTerminal()) {
          return null;
        }
        for (var op : instruction.getPcode()) {
          switch (op.getOpcode()) {
            case PcodeOp.LOAD, PcodeOp.STORE, PcodeOp.CALL, PcodeOp.CALLIND,
                PcodeOp.CALLOTHER, PcodeOp.RETURN -> {
              return null;
            }
          }
          if (writesFrame(op)) {
            return null;
          }
          for (var input : op.getInputs()) {
            if (input.isRegister()) {
              var register = program.getRegister(input);
              if (register == null || materialized == null
                  || !register.getBaseRegister().equals(materialized)) {
                return null;
              }
            }
          }
          var output = op.getOutput();
          if (output != null && output.isRegister()) {
            var physical = program.getRegister(output);
            if (physical == null) {
              return null;
            }
            var register = physical.getBaseRegister();
            if (materialized != null && !materialized.equals(register)) {
              return null;
            }
            materialized = register;
          }
        }
        if (instruction.getFallThrough() == null) {
          return null;
        }
        cursor = instruction.getFallThrough();
      }
      return null;
    }

    /** Prove a constant-tag allocation wrapper, not an arbitrary branch/join.
     * SDK GenerateAllocateObjectHelper extracts size from that tag, loads
     * Thread::top into x0 and stores the advanced pointer into the same slot.
     * No Thread offset, CID, object size or app-specific immediate is assumed.
     */
    private boolean allocationHelper(Address target,
        ghidra.program.model.lang.Register tags) throws CancelledException {
      var prefix = new java.util.ArrayList<Instruction>();
      Address cursor = target;
      Long top = null;
      var tagValues = new java.util.HashSet<ghidra.program.model.lang.Register>();
      tagValues.add(tags.getBaseRegister());
      ghidra.program.model.lang.Register advanced = null;
      for (int count = 0; count < 12; count++) {
        monitor.checkCancelled();
        Instruction instruction = program.getListing().getInstructionAt(cursor);
        if (instruction == null) {
          return false;
        }
        if (count == 0 && !java.util.Arrays.asList(instruction.getInputObjects()).contains(tags)) {
          return false;
        }
        // Track size derived from the wrapper's tag register. The new top
        // must actually be x0 + that size, not an arbitrary value stored in THR.
        boolean derivesTag = false;
        for (Object input : instruction.getInputObjects()) {
          if (input instanceof ghidra.program.model.lang.Register register) {
            derivesTag |= tagValues.contains(register.getBaseRegister());
          }
        }
        var destination = instruction.getRegister(0);
        var size = instruction.getNumOperands() > 2 ? instruction.getRegister(2) : null;
        boolean advancesTop = top != null && instruction.getMnemonicString().equalsIgnoreCase("add")
            && register(instruction, 1, "x0") && size != null
            && tagValues.contains(size.getBaseRegister());
        for (Object output : instruction.getResultObjects()) {
          if (output instanceof ghidra.program.model.lang.Register register) {
            var base = register.getBaseRegister();
            tagValues.remove(base);
            if (base.equals(advanced)) advanced = null;
            if (derivesTag) tagValues.add(base);
          }
        }
        if (advancesTop && destination != null) advanced = destination.getBaseRegister();
        prefix.add(instruction);
        if (top == null) top = DartRuntimeCalls.threadLoad(program, prefix, "x0");
        if (top != null) {
          for (var op : instruction.getPcode()) {
            if (op.getOpcode() != PcodeOp.STORE || op.getInput(2).getSize() != 8) {
              continue;
            }
            var objects = instruction.getOpObjects(instruction.getNumOperands() - 1);
            Long offset = null;
            boolean thread = false;
            boolean otherRegister = false;
            for (Object object : objects) {
              if (object instanceof ghidra.program.model.lang.Register register) {
                thread |= register.equals(program.getRegister("THR"));
                otherRegister |= !register.equals(program.getRegister("THR"));
              } else if (object instanceof ghidra.program.model.scalar.Scalar scalar) {
                offset = scalar.getSignedValue();
              }
            }
            var stored = instruction.getRegister(0);
            if (thread && !otherRegister && top.equals(offset) && advanced != null
                && stored != null && stored.getBaseRegister().equals(advanced)) {
              return true;
            }
          }
        }
        if (instruction.getFallThrough() == null || instruction.getFlowType().isCall()) {
          return false;
        }
        cursor = instruction.getFallThrough();
      }
      return false;
    }

    private boolean writesFrame(PcodeOp op) {
      var output = op.getOutput();
      if (output == null || !output.isRegister()) {
        return false;
      }
      for (String name : new String[] {"x15", "x29", "x30", "sp"}) {
        var register = program.getRegister(name);
        if (new AddressSet(output.getAddress(), output.getAddress().add(output.getSize() - 1))
            .intersects(register.getAddress(), register.getAddress().add(register.getNumBytes() - 1))) {
          return true;
        }
      }
      return false;
    }

    private boolean frameFree(AddressSetView body) throws CancelledException {
      var instructions = program.getListing().getInstructions(body, true);
      while (instructions.hasNext()) {
        monitor.checkCancelled();
        for (var op : instructions.next().getPcode()) {
          if (writesFrame(op)) {
            return false;
          }
        }
      }
      return true;
    }

    private boolean threadTails(AddressSetView body) throws CancelledException {
      var instructions = program.getListing().getInstructions(body, true);
      boolean found = false;
      boolean frameless = frameFree(body);
      while (instructions.hasNext()) {
        monitor.checkCancelled();
        Instruction instruction = instructions.next();
        if (instruction.getFlowType().isJump() && instruction.getFlowType().isComputed()
            && !switchBranches.contains(instruction.getAddress())
            && !instruction.getMnemonicString().equalsIgnoreCase("brk")) {
          if (balancedTail(instruction, body)) {
            found = true;
            continue;
          }
          if (!frameless) {
            return false;
          }
          var target = instruction.getRegister(0);
          var previous = instruction.getPrevious();
          if (target == null || previous == null || !body.contains(previous.getAddress())
              || !instruction.getAddress().equals(previous.getFallThrough())) {
            return false;
          }
          var refs = program.getReferenceManager().getReferencesTo(instruction.getAddress());
          while (refs.hasNext()) {
            if (refs.next().getReferenceType().isFlow()) {
              return false;
            }
          }
          if (DartRuntimeCalls.threadLoad(program, List.of(previous), target.getName()) == null
              && !poolTail(previous, target, body)) {
            return false;
          }
          found = true;
        }
      }
      return found;
    }

    /** AOT code-object tail entry: PP -> CODE_REG -> one of Code's four
     * cached entry-point words. This proves a call role, never the callee's
     * address/signature. Normal/monomorphic/unchecked fields share this ABI;
     * pool indices and target registers are not tied to an application.
     */
    private boolean poolTail(Instruction load, ghidra.program.model.lang.Register target,
        AddressSetView body) {
      var result = load.getRegister(0);
      if (!load.getMnemonicString().equalsIgnoreCase("ldur") || result == null
          || result.getNumBytes() != 8 || !result.equals(target)) return false;
      boolean code = false;
      boolean entry = false;
      for (Object object : load.getOpObjects(1)) {
        if (object instanceof ghidra.program.model.lang.Register register) {
          if (!register.equals(program.getRegister("x24"))) return false;
          code = true;
        } else if (object instanceof ghidra.program.model.scalar.Scalar value) {
          // UntaggedCode: header then four target-word entry caches; tagged base.
          long offset = value.getSignedValue();
          entry = offset >= 7 && offset <= 31 && (offset & 7) == 7;
        }
      }
      return code && entry && DartRuntimeCalls.poolLoad(program,
          DartRuntimeCalls.blockBefore(program, body, load), "x24") != null;
    }

    /** LeaveFrame before BR proves a tail transfer, even when its target is
     * dynamic. Keep CALLIND, not an invented concrete callee or return value.
     * A jump table inside a live frame does not satisfy this epilogue proof.
     */
    private boolean balancedTail(Instruction branch, AddressSetView body) {
      if (!isFrame(body.getMinAddress())) {
        return false;
      }
      var pop = branch.getPrevious();
      var restore = pop == null ? null : pop.getPrevious();
      if (restore == null || !body.contains(restore.getAddress())
          || !branch.getAddress().equals(pop.getFallThrough())
          || !pop.getAddress().equals(restore.getFallThrough())) {
        return false;
      }
      try {
        // Official ARM64 LDP FP,LR,[VMSP],#16, paired with the SDK frame save.
        if (program.getMemory().getInt(pop.getAddress()) != 0xa8c179fd) {
          return false;
        }
      } catch (MemoryAccessException e) {
        return false;
      }
      var operations = restore.getPcode();
      if (operations.length != 1 || operations[0].getOpcode() != PcodeOp.COPY
          || !register(restore, 0, "x15") || !register(restore, 1, "x29")) {
        return false;
      }
      for (Instruction instruction : List.of(pop, branch)) {
        var references = program.getReferenceManager().getReferencesTo(instruction.getAddress());
        while (references.hasNext()) {
          if (references.next().getReferenceType().isFlow()) {
            return false;
          }
        }
      }
      return true;
    }

    private void collectCalls(Instruction instruction, AddressSet calls) {
      var flow = instruction.getFlowType();
      if (flow.isCall() && !flow.isComputed()) {
        for (Address target : instruction.getFlows()) {
          if (region.contains(target) && this.target.aligned(target.getOffset())) {
            calls.add(target);
          }
        }
      }
    }
  }

  /** Recover the ordinary ARM64 entry before disassembly when Code.payloadInfo
   * is unavailable. MonomorphicCheckedEntryAOT branches back to the THR miss
   * trampoline. A bare THR tail call is itself a valid, different function. */
  public static int normalEntryOffset(ByteBuffer text, int pc, int size, int normal) {
    if (size <= normal) return 0;
    int first = text.getInt(pc);
    int second = text.getInt(pc + 4);
    int checked = text.getInt(pc + 8);
    if ((first & 0xffc003ff) == 0xf9400350 && second == 0xd61f0200) { // ldr x16,[THR]; br x16
      int cmp;
      if (normal == 20 && checked == 0x78401010) { // ldurh w16,[x0,#1]
        cmp = 12;
      } else if (normal == 24 && checked == 0xf85ff010 && text.getInt(pc + 12) == 0xd34c7e10) {
        cmp = 16; // ldur x16,[x0,#-1]; ubfx x16,x16,#12,#20
      } else {
        return 0;
      }
      int branch = 0x54000001 | ((-(cmp + 4) / 4 & 0x7ffff) << 5);
      if ((text.getInt(pc + cmp) & 0x7fffffff) == 0x6b1004bf
          && text.getInt(pc + cmp + 4) == branch) return cmp + 8;
    }
    // GenerateFixCallersTargetStub uses BranchOnMonomorphicCheckedEntryJIT:
    // BRK padding surrounds a single forward branch to the alternate body.
    if (first == 0xd4200000 && second == first && (checked & 0xfc000000) == 0x14000000) {
      int target = 8 + (checked & 0x03ffffff) * 4;
      // The JIT padding can extend past the entry cached by the AOT reader.
      for (int offset = 12; offset < normal; offset += 4) {
        if (text.getInt(pc + offset) != first) return 0;
      }
      if (target > normal && target < size) return normal;
    }
    return 0;
  }

  private static AddressSet scanCandidates(Program program, AddressSetView region,
      TaskMonitor monitor) throws CancelledException {
    AddressSet result = new AddressSet();
    for (var range : region) {
      long length = range.getLength();
      long offset = (4 - (range.getMinAddress().getOffset() & 3)) & 3;
      boolean afterTerminal = false;
      while (offset + 4 <= length) {
        monitor.checkCancelled();
        int size = (int) Math.min(65544, length - offset);
        byte[] bytes = new byte[size];
        try {
          program.getMemory().getBytes(range.getMinAddress().add(offset), bytes);
        } catch (MemoryAccessException e) {
          break;
        }
        var buffer = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
        int step = Math.min(65536, size - size % 4);
        for (int i = 0; i < step; i += 4) {
          int word = buffer.getInt(i);
          Address address = range.getMinAddress().add(offset + i);
          boolean padding = word == 0 || word == 0xd503201f || (word & 0xffe0001f) == 0xd4200000;
          if (afterTerminal && !padding) {
            result.add(address);
            afterTerminal = false;
          }
          // SDK Assembler::EnterFrame: stp FP,LR,[VMSP,#-16]!; mov FP,VMSP.
          // The two MOV encodings are architecture equivalents, not SDK versions.
          if (word == 0xa9bf79fd && i + 8 <= size) {
            int next = buffer.getInt(i + 4);
            if (next == 0xaa0f03fd || next == 0x910001fd) {
              result.add(address);
            }
          }
          // These encodings are only candidate anchors. The official decoder
          // supplies all subsequent control-flow and instruction semantics.
          afterTerminal |= (word & 0xfffffc1f) == 0xd65f0000
              || (word & 0xffe0001f) == 0xd4200000 || (word & 0xfc000000) == 0x14000000
              || (word & 0xfffffc1f) == 0xd61f0000
              || (word & 0xff00001e) == 0x5400000e;
        }
        offset += step;
      }
    }
    return result;
  }

  private static AddressSet executableRegion(Program program, AddressSetView selected) {
    return program.getMemory().getExecuteSet().intersect(selected)
        .intersect(program.getMemory().getLoadedAndInitializedAddressSet());
  }
}
