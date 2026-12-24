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
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;
import ghidra.util.exception.InvalidInputException;
import ghidra.util.task.TaskMonitor;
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
    AddressSet callbackBodies = scan ? discovery.rules.prepare(log) : new AddressSet();
    discovery.addEntries(seeds);
    if (scan) {
      discovery.candidates.add(discovery.rules.scan());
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

  private record Trace(AddressSet body, AddressSet calls, int failure, boolean mayReturn) {
    boolean complete() {
      return failure == 0;
    }
  }

  /** ISA-specific evidence. Only Discovery may promote a candidate, change
   * function ownership or resolve conflicts between competing traces. */
  interface Entries {
    AddressSet scan() throws CancelledException;
    boolean isFrame(Address entry);
    default AddressSet prepare(MessageLog log) throws CancelledException { return new AddressSet(); }
    default Address checkedEntry(Address checked) { return null; }
    default Address allocationThunk(Address entry) throws CancelledException { return null; }
    default void scanAfterNoReturns(java.util.Set<Address> targets, AddressSet candidates) {}
    default boolean requiresCallerFrame(Address entry, java.util.Set<Address> entries)
        throws CancelledException { return false; }
    default boolean frameFree(AddressSetView body) throws CancelledException { return false; }
    default boolean threadTails(AddressSetView body, AddressSetView switches)
        throws CancelledException { return false; }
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
    private final Entries rules;

    Discovery(Program program, AddressSet region, TaskMonitor monitor) {
      target = DartTarget.of(program);
      rules = switch (target) {
        case ARM64 -> new DartArm64Entries(program, region, monitor);
        case X64 -> new DartX64Entries(program, region, monitor);
      };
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

    void run(MessageLog log) throws CancelledException {
      // SDK monomorphic entries branch back to a THR miss trampoline and
      // otherwise fall into the unchecked entry. The payload start is not
      // itself a Dart method entry. Prove the whole shape before splitting it.
      AddressSet misses = new AddressSet();
      var scanned = candidates.getAddresses(true);
      while (scanned.hasNext()) {
        monitor.checkCancelled();
        Address checked = scanned.next();
        Address normal = rules.checkedEntry(checked);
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
        rules.scanAfterNoReturns(noReturns, candidates);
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
            if (rules.requiresCallerFrame(entry, entries)) {
              continue;
            }
            Address tail = rules.allocationThunk(entry);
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
        boolean tailCalls = traces.get(entry).complete()
            && rules.threadTails(item.getValue(), switchBranches);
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
        Address callTarget = flow.isCall() && !flow.isComputed() ? directCallTarget(instruction) : null;
        if (callTarget != null) {
          var callee = program.getFunctionManager().getFunctionAt(callTarget);
          noReturn = noReturns.contains(callTarget)
              || (callee != null && callee.hasNoReturn());
          // SuspendStub (Await / Yield) leaves the caller's frame directly and
          // returns the Future/Stream/Iterable to the caller's caller.
          if (!noReturn && callee != null && DartThreadCalls.isSuspendPoint(program, callee)) {
            mayReturn = true;
          }
        }
        // CALL_RETURN is a tail call, not proof that the target cannot return.
        // Exclude trap instructions: x64 INT3 has COMPUTED_CALL_TERMINATOR flow.
        mayReturn |= flow.isCall() && flow.isTerminal() && !noReturn && !trap;
        if (!trap && !noReturn && instruction.getFallThrough() != null) {
          work.add(instruction.getFallThrough());
        }
      }
      if ((failure & ~(INDIRECT | FALLTHROUGH_ENTRY)) == 0) {
        // Only a stack-neutral prefix can fall into a separately known entry.
        if ((failure & FALLTHROUGH_ENTRY) != 0 && rules.frameFree(body)) {
          failure &= ~FALLTHROUGH_ENTRY;
        }
        if ((failure & INDIRECT) != 0 && rules.threadTails(body, switchBranches)) {
          failure &= ~INDIRECT;
          mayReturn = true;
        }
      }
      return new Trace(body, calls, failure, mayReturn);
    }

    private static Address directCallTarget(Instruction instruction) {
      Address target = null;
      for (var ref : instruction.getReferencesFrom()) {
        if (!ref.getReferenceType().isCall()) continue;
        if (target != null && !target.equals(ref.getToAddress())) return null;
        target = ref.getToAddress();
      }
      return target;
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
      // Dart AOT IndirectGotoInstr uses immutable ObjectPool Int32 TypedData
      // offset tables relative to a PC-relative code base.
      DartSwitchTables.findInBody(program, trace.body(), region, monitor)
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
          && (entries.contains(entry) || rules.isFrame(entry)));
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

  private static AddressSet executableRegion(Program program, AddressSetView selected) {
    return program.getMemory().getExecuteSet().intersect(selected)
        .intersect(program.getMemory().getLoadedAndInitializedAddressSet());
  }
}
