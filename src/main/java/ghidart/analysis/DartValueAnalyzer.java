/**
 * Retain machine-value uses from Ghidra's SSA, with optional validated L2 provenance.
 *
 * PP origins are scoped to one SSA input or definition, not a global pool ID.
 * Constant-only merges retain at most eight alternatives; relative-address
 * merges require exactly the same origin and displacement on every input.
 * Loads are never evaluated from file bytes: writable pools and relocations
 * must not become invented constants. Facts live in a program property, without
 * bulk comments or fake addresses. Only complete, already-defined executable
 * call targets and bounded concrete memory accesses receive native references.
 * Reanalysis removes only owned refs and unchanged generated local names.
 */
package ghidart.analysis;

import ghidart.target.DartTarget;
import static ghidart.analysis.DartSsaValues.ALTERNATIVES;

import com.google.gson.Gson;
import ghidart.analysis.DartSsaValues.Term;
import ghidart.analysis.DartFunctionFacts.Link;
import ghidart.snapshot.DartDispatchTable;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.util.importer.MessageLog;
import ghidra.framework.options.Options;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOverflowException;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Selected-function SSA uses, concrete references and validated Dart declaration uses. */
public final class DartValueAnalyzer {
  public static final String PROPERTY = DartFunctionFacts.PROPERTY;
  private static final Gson JSON = new Gson();
  private boolean namePoolValues = true;
  private boolean nameThreadValues = true;
  private boolean recoverAbi = true;
  private boolean nameHeapBases;
  private int timeoutSeconds = 20;

  /**
   * Null origin means a numeric constant. Other values are byte offsets from the named base.
   * Input identifies the SSA use, not a Dart source parameter. Call/return
   * indices exclude their control target. Sequence is local to this SSA result.
   */
  public record Use(String site, int sequence, String kind, int input, int width,
      String origin, long value) {}

  /** Proved receiver layouts and declaration uses, not exact runtime CIDs.
   * Declarations are logical
   * database addresses, not runtime pointers. Value records the physical call
   * input index when kind is call-argument, not a Dart logical parameter index.
   */
  public record ObjectUse(String site, String kind, String declaration, String value) {}

  public static List<ObjectUse> objectUses(Program program, Function function) {
    return DartFunctionFacts.objectUses(program, function);
  }

  public enum ValueStatus {
    NONE("No saved value evidence"), SUMMARY("Only call and return summaries"),
    FULL("Full function analysis saved");

    public final String description;
    ValueStatus(String description) { this.description = description; }
  }

  /** Read all saved SSA values in one operation, without exposing ownership metadata. */
  public record SavedValues(List<Use> uses, List<ValueFlow> flows, List<CallInput> calls,
      List<ReturnValue> returns, ValueStatus status) {}

  public static SavedValues savedValues(Program program, Function function) {
    return DartFunctionFacts.values(program, function);
  }

  /** A stronger boundary invalidates prior SSA, not just its displayed count.
   * Revoke only our unchanged names, types and references while the old function
   * still exists. The next explicit Value Uses run recovers ABI and facts anew.
   */
  public static void invalidate(Program program, Function function) {
    DartFunctionFacts.invalidate(program, function);
  }

  /** A physical write and its SSA sources. Offsets are bytes from a proved
   * parameter, SSA local or THR table, not an inferred class layout. Width is
   * physical; sources describe value provenance, including truncation. GC may
   * relocate pointers. Conditional sources can also be replaced by a call.
   */
  public record ValueSource(String kind, String site, String detail, boolean conditional) {
    ValueSource(String kind, String site, String detail) { this(kind, site, detail, false); }
  }
  public record ValueFlow(String site, String base, long offset, int width,
      List<ValueSource> sources) {}

  public static List<ValueFlow> flows(Program program, Function function) {
    return savedValues(program, function).flows();
  }

  /** Physical SSA arguments, not inferred source-level Dart parameters.
   * A target is input -1. Sources retain call effects and uncertainty; an
   * expression shows the actual arithmetic without guessing a receiver CID.
   */
  public record CallInput(String site, int input, int width, String expression,
      List<ValueSource> sources, ValueExpression tree, String contract, String argumentName) {
    public CallInput(String site, int input, int width, String expression, List<ValueSource> sources) {
      this(site, input, width, expression, sources, null, null, null);
    }

    public String label() {
      if (input < 0) return "Call target";
      return "Physical input " + input + (argumentName == null ? "" : " (" + argumentName + ")");
    }
  }

  public static List<CallInput> callInputs(Program program, Function function) {
    return savedValues(program, function).calls();
  }

  /** Physical returned SSA values, including branch alternatives. These are
   * saved evidence, not a claim that a declared return type is an exact CID.
   */
  public record ReturnValue(String site, int input, int width, String expression,
      List<ValueSource> sources, ValueExpression tree, String contract) {
    public ReturnValue(String site, int input, int width, String expression, List<ValueSource> sources) {
      this(site, input, width, expression, sources, null, null);
    }
  }

  /** Bounded physical SSA expression. LOAD retains its address and address space;
   * a parameter retains its storage as well as its ordinal. No string parsing or
   * inferred object type is used when binding a saved expression at a call.
   */
  public record ValueExpression(String kind, int width, String value, String site,
      List<ValueExpression> inputs) {}

  /** Internal stub save/restore values are not returns of a void/no-return call. */
  public static boolean callHasNoResult(Program program, Function caller, Address site) {
    var signature = caller == null ? null : DartRuntimeCalls.callSignature(program, caller, site);
    return signature != null && (signature.hasNoReturn()
        || signature.getReturnType() instanceof ghidra.program.model.data.VoidDataType);
  }

  public static String contract(Function function) {
    return DartFunctionFacts.contract(function);
  }

  public static List<ReturnValue> returnValues(Program program, Function function) {
    return savedValues(program, function).returns();
  }

  private record Facts(List<Use> uses, List<Link> links, Map<Address, Set<Address>> targets,
      Map<Address, String> dispatchMethods,
      List<ValueFlow> flows, List<CallInput> calls, List<ReturnValue> returns) {}

  public String getName() { return "Dart Value Uses"; }

  public boolean canAnalyze(Program program) {
    return DartTarget.supports(program);
  }

  public boolean getDefaultEnablement(Program program) {
    return false;
  }

  public void registerOptions(Options options, Program program) {
    DartOptions.registerValues(options);
  }

  public void optionsChanged(Options options, Program program) {
    recoverAbi = options.getBoolean(DartOptions.ABI_FIRST, true);
    nameHeapBases = options.getBoolean(DartOptions.HEAP_NAMES, false);
    namePoolValues = options.getBoolean(DartOptions.POOL_NAMES, true);
    nameThreadValues = options.getBoolean(DartOptions.THREAD_NAMES, true);
    timeoutSeconds = DartOptions.timeout(options);
  }

  /** Read the saved use index; this does not trigger analysis or read a snapshot. */
  public static List<Use> uses(Program program, Function function) {
    return savedValues(program, function).uses();
  }

  public boolean added(Program program, AddressSetView entries, TaskMonitor monitor, MessageLog log)
      throws CancelledException {
    try (var output = new DartAnalysisLog(program, log)) {
      return analyze(program, entries, List.of(), monitor, output.messages());
    }
  }

  /** Prepare nearby callees but only publish full analysis for the requested function. */
  public boolean analyzeFunction(Program program, Function function, TaskMonitor monitor,
      MessageLog log) throws CancelledException {
    return analyzeFunctions(program, new AddressSet(function.getEntryPoint()), monitor, log);
  }

  /** All user entry points share neighbourhood preparation and value recovery. */
  public boolean analyzeFunctions(Program program, AddressSetView selected, TaskMonitor monitor,
      MessageLog log) throws CancelledException {
    try (var output = new DartAnalysisLog(program, log)) {
      var messages = output.messages();
      var roots = new ArrayList<Function>();
      for (var address : selected.getAddresses(true)) {
        monitor.checkCancelled();
        var function = program.getFunctionManager().getFunctionAt(address);
        if (function != null && !function.isExternal() && !function.isThunk()) roots.add(function);
      }
      if (roots.isEmpty()) {
        messages.appendMsg(getName(), "No functions selected; no analysis was run.");
        return false;
      }
      messages.appendMsg(getName(), "Requested functions: " + roots.size());
      return analyze(program, selected, roots, monitor, messages);
    }
  }

  // Script calls through added() request only the supplied entries. Interactive
  // requests also prepare the bounded neighbourhood of each root. Both paths
  // take a single snapshot of dispatch targets after ABI recovery.
  private boolean analyze(Program program, AddressSetView entries, List<Function> roots,
      TaskMonitor monitor, MessageLog log) throws CancelledException {
    if (recoverAbi) {
      var options = DartOptions.functionOptions(program);
      boolean prepared = roots.isEmpty()
          ? DartAbiAnalyzer.prepare(program, entries, options, monitor, log)
          : DartAbiAnalyzer.prepareSelection(program, roots, options, monitor, log);
      if (!prepared) return false;
    }
    long started = System.nanoTime();
    var metadata = DartObjectIndex.read(program, monitor);
    var decompiler = new DecompInterface();
    decompiler.toggleCCode(false);
    decompiler.toggleSyntaxTree(true);
    try {
      if (!decompiler.openProgram(program)) {
        log.appendMsg(getName(), decompiler.getLastMessage());
        return false;
      }
      var prepared = new HashSet<Address>();
      for (var root : roots) {
        monitor.checkCancelled();
        prepareRoot(program, root, prepared, decompiler, metadata.tables(), monitor, log);
      }
      return analyzeSelected(program, entries, metadata, decompiler, !roots.isEmpty(), started, monitor, log);
    } finally {
      decompiler.dispose();
    }
  }

  /** Summaries do not create names, types or XREFs in callees. Bound each
   * neighbourhood and flush its SSA before reusing the native process. */
  private void prepareRoot(Program program, Function root, Set<Address> prepared,
      DecompInterface decompiler, DartDispatchTable tables, TaskMonitor monitor, MessageLog log)
      throws CancelledException {
    var functions = new LinkedHashMap<Address, Function>();
    functions.put(root.getEntryPoint(), root);
    var frontier = List.of(root);
    boolean bounded = false;
    for (int depth = 0; depth < 2; depth++) {
      var next = new ArrayList<Function>();
      for (var caller : frontier) for (var callee : caller.getCalledFunctions(monitor).stream()
          .sorted(java.util.Comparator.comparing(Function::getEntryPoint)).toList()) {
        monitor.checkCancelled();
        if (callee.isExternal() || callee.isThunk() || functions.containsKey(callee.getEntryPoint())) continue;
        if (functions.size() == 128) { bounded = true; continue; }
        functions.put(callee.getEntryPoint(), callee);
        next.add(callee);
      }
      frontier = next;
    }
    int recovered = 0;
    int failed = 0;
    long started = System.nanoTime();
    try {
      monitor.initialize(functions.size() - 1, "Preparing local call return summaries");
      for (var callee : functions.values()) {
        monitor.checkCancelled();
        if (callee.equals(root) || prepared.contains(callee.getEntryPoint())) continue;
        if (System.nanoTime() - started > 30_000_000_000L) { bounded = true; break; }
        prepared.add(callee.getEntryPoint());
        monitor.setMessage("Dart return summary at " + callee.getEntryPoint());
        monitor.increment();
        var calls = List.<CallInput>of();
        var returns = List.<ReturnValue>of();
        if (!DartFunctionAnalyzer.incomplete(callee)) {
          var result = decompiler.decompileFunction(callee, timeoutSeconds, monitor);
          monitor.checkCancelled();
          if (result.decompileCompleted() && result.getHighFunction() != null) {
            var values = new DartSsaValues(program, callee, monitor, tables::dispatchTarget);
            var facts = collect(program, callee, result.getHighFunction(), monitor, values,
                null, null, null, tables);
            calls = facts.calls();
            returns = facts.returns();
            recovered++;
          } else failed++;
        } else failed++;
        // A failed refresh must not leave the previous return proof available.
        DartFunctionFacts.saveSummary(program, callee, calls, returns);
      }
    } finally {
      decompiler.flushCache();
    }
    log.appendMsg(getName(), recovered + " local return summaries prepared; " + failed
        + " unavailable." + (bounded ? " Scope/time limit reached; deeper returns remain unknown." : ""));
  }

  private boolean analyzeSelected(Program program, AddressSetView entries, DartObjectIndex.Metadata metadata,
      DecompInterface decompiler, boolean interactive, long started, TaskMonitor monitor, MessageLog log)
      throws CancelledException {
    var index = metadata.objects();
    var tables = metadata.tables();
    var objects = new DartObjectUses(program, index);
    boolean refineCalls = interactive && recoverAbi
        && !DartOptions.functionOptions(program).getBoolean(DartOptions.MEMORY_OPTION, false);
    int functions = 0;
    int uses = 0;
    int links = 0;
    int objectUses = 0;
    int valueNames = 0;
    int nativeTypes = 0;
    int skipped = 0;
    int failed = 0;
    int timedOut = 0;
    monitor.setMessage(getName() + ": counting selected functions");
    long total = 0;
    var count = program.getFunctionManager().getFunctions(entries, true);
    while (count.hasNext()) {
      monitor.checkCancelled();
      count.next();
      total++;
    }
    monitor.initialize(total);
    monitor.setIndeterminate(false);
    monitor.setShowProgressValue(true);
    var selected = new ghidra.program.model.util.AcyclicCallGraphBuilder(program, entries, false)
        .getDependencyGraph(monitor);
    monitor.initialize(total);
    monitor.setIndeterminate(false);
    var thrReg = program.getRegister("THR");
    var thrType = DartThreadAnalyzer.threadPointerType(program);
    var gdtReg = program.getRegister("GDT");
    var gdtType = gdtReg == null ? null : DartThreadAnalyzer.dispatchTablePointerType(program);
    long visited = 0;
    while (!selected.isEmpty()) {
      monitor.checkCancelled();
      var function = program.getFunctionManager().getFunctionAt(selected.pop());
      if (function == null) continue;
      visited++;
      String current = getName() + " " + visited + "/" + total + " at "
          + function.getEntryPoint();
      monitor.setMessage(current + ": decompiling (limit " + timeoutSeconds + " s)");
      try {
        if (function.isExternal()) {
          skipped++;
          continue;
        }
        // Revoke old facts even if the new body cannot be decompiled. Never
        // delete a pre-existing or subsequently user-owned reference.
        invalidate(program, function);
        if (DartFunctionAnalyzer.incomplete(function)) {
          skipped++;
          continue;
        }
        var result = decompiler.decompileFunction(function, timeoutSeconds, monitor);
        monitor.checkCancelled();
        if (!result.decompileCompleted() || result.getHighFunction() == null) {
          failed++;
          if (result.isTimedOut()) timedOut++;
          if (failed <= 5) {
            log.appendMsg(getName(), function.getEntryPoint() + ": "
                + (result.isTimedOut() ? "decompiler timeout" : result.getErrorMessage()));
          }
          continue;
        }
        monitor.setMessage(current + ": collecting SSA uses");
        var high = result.getHighFunction();
        var dispatch = interactive
            ? new DartDispatchCalls(function, decompiler, timeoutSeconds, monitor) : null;
        var pass = analyzeCalls(program, high, objects, index, tables, dispatch, monitor);
        if (refineCalls && dispatch.recover(high, pass.values(), pass.facts().targets(), index, log)) {
          high = dispatch.reanalyze();
          if (high != null) pass = analyzeCalls(program, high, objects, index, tables, dispatch, monitor);
          if (high == null || !dispatch.stable(pass.facts().targets())) {
            DartThreadCalls.clearDispatch(program, function);
            log.appendMsg(getName(), "Unstable dispatch inputs at " + function.getEntryPoint());
            failed++;
            continue;
          }
        }
        var facts = pass.facts();
        monitor.setMessage(current + ": saving references and names");
        var semantics = objects.collect(function, high, pass.objects(), monitor);
        var overrideLinks = facts.links().stream()
            .filter(link -> "call-override".equals(link.kind())).toList();
        try (var writer = new DartFunctionFacts(program, function)) {
          if (!overrideLinks.isEmpty()) {
            int installed = writer.link(overrideLinks);
            if (writer.hasCallOverride()) {
              decompiler.flushCache();
              var refreshed = decompiler.decompileFunction(function, timeoutSeconds, monitor);
              monitor.checkCancelled();
              if (refreshed.decompileCompleted() && refreshed.getHighFunction() != null) {
                high = refreshed.getHighFunction();
                var postSsa = new DartSsaValues(program, function, monitor, tables::dispatchTarget);
                var postCache = objects.analyze(high, postSsa, dispatch, tables.classIdBits(), monitor);
                postCache.dispatchResults.putAll(pass.objects().dispatchResults);
                semantics = objects.collect(function, high, postCache, monitor);
                facts = collect(program, function, high, monitor, postSsa, index, objects, postCache, tables);
                links += installed;
              } else {
                writer.revokeOwnedLinks();
                log.appendMsg(getName(), function.getEntryPoint()
                    + ": post-override refresh failed; rolled back call overrides and kept pre-override facts");
              }
            } else {
              links += installed;
            }
          }
          links += writer.link(collectRegularLinks(program, facts, semantics, monitor));
          for (var dm : facts.dispatchMethods().entrySet()) {
            DartOwnedFacts.setPreComment(program, dm.getKey(), "GDT: " + dm.getValue());
          }
          semantics.publishNames(writer, high);
          if (thrType != null) {
            writer.typeAmbientRegister(high, thrReg, thrType);
          }
          if (gdtType != null) {
            writer.typeAmbientRegister(high, gdtReg, gdtType);
          }
          nativeTypes += DartTypeContracts.apply(function, high, semantics.types());
          objectUses += semantics.uses().size();
          if (nameHeapBases) nameHeapBases(program, function, high, writer, monitor);
          if (namePoolValues || nameThreadValues) {
            var currentHigh = high;
            valueNames += DartPoolReferences.nameValues(program, function, currentHigh,
                namePoolValues, nameThreadValues, (value, name) -> writer.name(currentHigh, value, name, null), monitor);
          }
          writer.publish(facts.uses(), facts.flows(), facts.calls(), facts.returns(), semantics.uses());
        }
        functions++;
        uses += facts.uses().size();
      } finally {
        // References and native local symbols can affect subsequent SSA.
        // Flush on failures too, rather than retaining a failed function.
        decompiler.flushCache();
        monitor.setProgress(visited);
      }
    }
    long seconds = (System.nanoTime() - started) / 1_000_000_000;
    String summary = functions + " functions, " + uses + " machine-value uses, "
        + links + " references/relations, " + objectUses + " Dart object uses; " + skipped + " skipped, " + failed
        + " failed (" + timedOut + " timed out), " + nativeTypes + " native parameter/return types, "
        + valueNames + " PP/THR values named, " + seconds + " s.";
    monitor.setMessage(getName() + ": " + summary);
    log.appendMsg(getName(), summary + " PP offsets are not pool entries.");
    return true;
  }

  private static List<Link> collectRegularLinks(Program program, Facts facts,
      DartObjectUses.Result semantics, TaskMonitor monitor) throws CancelledException {
    var result = new ArrayList<Link>();
    for (var link : facts.links()) {
      if (!"call-override".equals(link.kind())) result.add(link);
    }
    for (var use : semantics.uses()) {
      result.add(new Link(use.site(), use.declaration(), "declaration"));
    }
    for (var use : facts.uses()) {
      if (use.origin() == null || !use.origin().startsWith("THR_TABLE:")) continue;
      if (!use.kind().equals("read") && !use.kind().equals("write")) continue;
      long pointer = Long.parseUnsignedLong(use.origin().substring(10), 16);
      try {
        Address model = ghidart.listing.DartSlotViews.indirectSlot(
            program, pointer, use.value(), use.width(), monitor);
        if (model != null) result.add(new Link(use.site(), model.toString(), use.kind()));
      } catch (java.io.IOException e) {
        throw new IllegalStateException("Cannot publish indirect THR access", e);
      }
    }
    return result;
  }

  private record Pass(DartSsaValues values, DartObjectUses.Values objects, Facts facts) {}

  private static Pass analyzeCalls(Program program, HighFunction high, DartObjectUses objects,
      DartObjectIndex index, DartDispatchTable tables, DartDispatchCalls dispatch,
      TaskMonitor monitor) throws CancelledException {
    var function = high.getFunction();
    var values = new DartSsaValues(program, function, monitor, tables::dispatchTarget);
    var cache = objects.analyze(high, values, dispatch, tables.classIdBits(), monitor);
    return new Pass(values, cache,
        collect(program, function, high, monitor, values, index, objects, cache, tables));
  }

  private static Facts collect(Program program, Function function, HighFunction high,
      TaskMonitor monitor, DartSsaValues values, DartObjectIndex index,
      DartObjectUses objects, DartObjectUses.Values objectCache,
      DartDispatchTable tables) throws CancelledException {
    var uses = new LinkedHashSet<Use>();
    var links = new LinkedHashSet<Link>();
    var resolved = new LinkedHashMap<Address, Set<Address>>();
    var dispatchMethods = new LinkedHashMap<Address, String>();
    var flows = new LinkedHashSet<ValueFlow>();
    var calls = new ArrayList<CallInput>();
    var returns = new ArrayList<ReturnValue>();
    var loads = new DartSsaValues.Loads();
    var operations = high.getPcodeOps();
    while (operations.hasNext()) {
      monitor.checkCancelled();
      var op = operations.next();
      Address site = op.getSeqnum().getTarget();
      if (!function.getBody().contains(site)) continue;
      directMemory(program, uses, links, op);
      switch (op.getOpcode()) {
        case PcodeOp.LOAD -> {
          add(uses, values, op, "read", 1, op.getOutput().getSize());
          memoryLinks(program, links, values, op, "read", op.getOutput().getSize());
        }
        case PcodeOp.STORE -> {
          add(uses, values, op, "write", 1, op.getInput(2).getSize());
          memoryLinks(program, links, values, op, "write", op.getInput(2).getSize());
          add(uses, values, op, "stored-value", 2, op.getInput(2).getSize());
          for (var address : values.read(op.getInput(1))) {
            if (address.origin() == null || !(address.origin().startsWith("ARG:")
                || address.origin().startsWith("THR_TABLE:") || address.origin().startsWith("LOCAL:"))) continue;
            var sources = sources(program, values, high, op.getInput(2), new HashSet<>(), new int[] {512});
            flows.add(new ValueFlow(site.toString(), address.origin(), address.value(),
                op.getInput(2).getSize(), List.copyOf(sources)));
          }
        }
        case PcodeOp.CALL, PcodeOp.CALLIND -> {
          var contract = callContract(program, op, values);
          var signature = DartRuntimeCalls.callSignature(program, function, site);
          var args = signature != null && DartArgumentCalls.inputsOnly(signature.getCallingConventionName())
              ? signature.getArguments() : null;
          DartSsaValues.DispatchCall dispatchCall = null;
          String method = null;
          var instruction = program.getListing().getInstructionAt(site);
          if (instruction != null && instruction.getFlowType().isComputed()
              && instruction.getFlowType().isCall()) {
            var target = op.getInput(0);
            dispatchCall = op.getOpcode() == PcodeOp.CALLIND ? values.dispatchCall(target) : null;
            Set<Term> targets = target.isAddress()
                ? Set.of(new Term(null, target.getOffset())) : values.read(target);
            for (var term : targets) {
              uses.add(new Use(site.toString(), op.getSeqnum().getTime(),
                  "call-target", 0, target.getSize(), term.origin(), term.value()));
            }
            var known = values.knownFunctions(targets);
            boolean dispatchLoad = values.dispatchLoad(target);
            boolean devirtualize = known.size() == 1 && targets.size() == 1 && dispatchLoad;
            if (!devirtualize && index != null) {
              if (known.size() > 1 && dispatchLoad) {
                method = index.commonMethodName(known);
              }
              if (method == null && dispatchCall != null) {
                method = index.dispatchSelectorMethodName(tables, site, dispatchCall.selectorSlot());
                if (method == null && objects != null && objectCache != null) {
                  var bounds = objects.upperBoundClasses(dispatchCall.receiver(), high, objectCache, monitor);
                  if (!bounds.isEmpty()) {
                    method = index.dispatchSelectorMethodName(tables, site,
                        dispatchCall.selectorSlot(), bounds);
                  }
                }
              }
              if (method != null) {
                dispatchMethods.put(site, method);
              }
            }
            for (var to : known) {
              links.add(new Link(site.toString(), to.toString(),
                  devirtualize ? "call-override" : "call"));
              resolved.computeIfAbsent(site, key -> new LinkedHashSet<>()).add(to);
            }
          }
          for (int i = 0; i < op.getNumInputs(); i++) {
            var node = op.getInput(i);
            var origins = new ArrayList<>(sources(program, values, high, node,
                java.util.Collections.newSetFromMap(new java.util.IdentityHashMap<>()), new int[] {512}));
            if (i == 0 && op.getOpcode() == PcodeOp.CALLIND) {
              if (method != null) origins.add(new ValueSource("dispatch method", site.toString(), method));
              var receiver = dispatchCall != null ? dispatchCall.receiver() : values.dispatchReceiver(node);
              if (receiver != null) origins.add(new ValueSource("dispatch receiver", site.toString(),
                  expression(program, receiver, 0)));
            }
            calls.add(new CallInput(site.toString(), i - 1, node.getSize(),
                expression(program, node, 0), List.copyOf(origins), tree(loads, node, 0, new int[] {256}), contract,
                args != null && i > 0 && args.length == op.getNumInputs() - 1 ? args[i - 1].getName() : null));
          }
          for (int i = 1; i < op.getNumInputs(); i++) {
            add(uses, values, op, "call-argument", i - 1, op.getInput(i).getSize(), i);
          }
        }
        case PcodeOp.BRANCHIND ->
            add(uses, values, op, "jump-target", 0, op.getInput(0).getSize());
        case PcodeOp.RETURN -> {
          for (int i = 1; i < op.getNumInputs(); i++) {
            add(uses, values, op, "return", i - 1, op.getInput(i).getSize(), i);
            var node = op.getInput(i);
            returns.add(new ReturnValue(site.toString(), i - 1, node.getSize(),
                expression(program, node, 0), List.copyOf(sources(program, values, high,
                    node, java.util.Collections.newSetFromMap(new java.util.IdentityHashMap<>()),
                    new int[] {512})), tree(loads, node, 0, new int[] {256}), contract(function)));
          }
        }
        case PcodeOp.INT_EQUAL, PcodeOp.INT_NOTEQUAL, PcodeOp.INT_LESS,
            PcodeOp.INT_LESSEQUAL, PcodeOp.INT_SLESS, PcodeOp.INT_SLESSEQUAL -> {
          for (int i = 0; i < 2; i++) {
            add(uses, values, op, "compare", i, op.getInput(i).getSize());
          }
        }
      }
    }
    return new Facts(List.copyOf(uses), List.copyOf(links), resolved,
        Map.copyOf(dispatchMethods), List.copyOf(flows), List.copyOf(calls), List.copyOf(returns));
  }

  /** Follow definitions, not textual proximity. Unknown branches stay explicit;
   * call side effects and arithmetic are never treated as identity operations.
   */
  private static Set<ValueSource> sources(Program program, DartSsaValues values, HighFunction high, Varnode node,
      Set<Varnode> path, int[] budget) throws CancelledException {
    values.monitor.checkCancelled();
    if (node.isConstant()) return Set.of(new ValueSource("constant", "",
        "0x" + Long.toUnsignedString(node.getOffset(), 16)));
    if (--budget[0] < 0 || path.size() >= 24 || !path.add(node)) return Set.of(new ValueSource("unknown", "", "SSA walk limit"));
    try {
      var op = node.getDef();
      if (op == null) {
        String detail = node.getHigh() instanceof ghidra.program.model.pcode.HighParam parameter
            ? "physical parameter " + parameter.getSlot() : node.getAddress().toString();
        return Set.of(new ValueSource("input", "", detail));
      }
      String site = op.getSeqnum().getTarget().toString();
      switch (op.getOpcode()) {
        case PcodeOp.COPY, PcodeOp.CAST -> {
          return sources(program, values, high, op.getInput(0), path, budget);
        }
        case PcodeOp.INT_ZEXT, PcodeOp.INT_SEXT, PcodeOp.SUBPIECE, PcodeOp.PIECE,
            PcodeOp.INT_ADD, PcodeOp.INT_SUB, PcodeOp.PTRADD, PcodeOp.PTRSUB,
            PcodeOp.INT_MULT, PcodeOp.INT_AND, PcodeOp.INT_OR, PcodeOp.INT_XOR,
            PcodeOp.INT_LEFT, PcodeOp.INT_RIGHT, PcodeOp.INT_SRIGHT -> {
          var result = new LinkedHashSet<ValueSource>();
          result.add(new ValueSource("transform", site, op.getMnemonic()
              + " -> " + node.getSize() + " bytes; operands are sources, not equal values"));
          for (var input : op.getInputs()) {
            result.addAll(sources(program, values, high, input, path, budget));
            if (result.size() > ALTERNATIVES)
              return Set.of(new ValueSource("unknown", site, "SSA sources limit"));
          }
          return result;
        }
        case PcodeOp.MULTIEQUAL -> {
          var result = new LinkedHashSet<ValueSource>();
          Set<ValueSource> common = null;
          boolean alternatives = false;
          for (var input : op.getInputs()) {
            var incoming = sources(program, values, high, input, path, budget);
            if (common == null) common = incoming;
            else if (!common.equals(incoming)) alternatives = true;
            result.addAll(incoming);
            if (result.size() > ALTERNATIVES) return Set.of(new ValueSource("unknown", site, "SSA alternatives limit"));
          }
          if (!alternatives) return result;
          var candidates = new LinkedHashSet<ValueSource>();
          for (var source : result)
            candidates.add(new ValueSource(source.kind(), source.site(), source.detail(), true));
          return candidates;
        }
        case PcodeOp.INDIRECT -> {
          if (node.getAddress().isStackAddress() && node.getOffset() < 0
              && node.getSize() == op.getInput(0).getSize() && op.getInput(1).isConstant()) {
            var effect = high.getOpRef((int) op.getInput(1).getOffset());
            if (effect != null && (effect.getOpcode() == PcodeOp.CALL || effect.getOpcode() == PcodeOp.CALLIND)) {
              var before = sources(program, values, high, op.getInput(0), path, budget);
              if (DartThreadCalls.preservesSpilledObjectType(program, high.getFunction(), effect.getSeqnum().getTarget())) return before;
              // Retain useful history without equating an arbitrary call's
              // post-state to its pre-state. The UI exposes this uncertainty.
              var result = new LinkedHashSet<ValueSource>();
              result.add(new ValueSource("call effect", effect.getSeqnum().getTarget().toString(),
                  "may change the local spill; earlier sources are conditional"));
              for (var source : before) result.add(new ValueSource(source.kind(), source.site(), source.detail(), true));
              return result.size() <= ALTERNATIVES ? result
                  : Set.of(new ValueSource("unknown", site, "SSA alternatives limit"));
            }
          }
        }
        case PcodeOp.CPOOLREF -> {
          var evidence = DartConstantPool.evidence(program, op.getSeqnum().getTarget());
          if (evidence.liftable()) {
            String kind = evidence.sourceKind() != null ? evidence.sourceKind() : "pool";
            return Set.of(new ValueSource(kind, site, evidence.value()));
          }
        }
        case PcodeOp.CALL, PcodeOp.CALLIND -> {
          var detail = new StringBuilder(op.getInput(0).toString());
          for (int i = 1; i < op.getNumInputs(); i++) {
            String argument = literal(program, op.getInput(i));
            if (argument != null) detail.append("; input ").append(i - 1)
                .append(" = ").append(JSON.toJson(argument));
          }
          return Set.of(new ValueSource("call result", site, detail.toString()));
        }
        case PcodeOp.LOAD -> {
          var addresses = values.read(op.getInput(1));
          if (!addresses.isEmpty()) return addresses.stream().map(address -> new ValueSource(
              "memory read", site, (address.origin() == null ? "0x" : address.origin() + " + 0x") + Long.toHexString(address.value())))
              .collect(java.util.stream.Collectors.toCollection(LinkedHashSet::new));
          return Set.of(new ValueSource("memory read", site,
              "runtime address: " + expression(program, op.getInput(1), 0)));
        }
      }
      return Set.of(new ValueSource("unknown", site, op.getMnemonic()));
    } finally {
      path.remove(node);
    }
  }

  private static String callContract(Program program, PcodeOp op, DartSsaValues values) throws CancelledException {
    // A call-site override has its own formal storage; do not bind it to the
    // function's ordinary contract merely because a native XREF names it.
    var caller = program.getFunctionManager().getFunctionContaining(op.getSeqnum().getTarget());
    if (caller != null && DartRuntimeCalls.hasOverride(program, caller, op.getSeqnum().getTarget())) return null;
    var targets = op.getOpcode() == PcodeOp.CALL ? Set.of(op.getInput(0).getAddress())
        : values.knownFunctions(values.read(op.getInput(0)));
    if (targets.size() != 1) return null;
    var target = program.getFunctionManager().getFunctionAt(targets.iterator().next());
    return target != null && op.getNumInputs() == target.getParameterCount() + 1
        && (op.getOutput() == null || op.getOutput().getSize() == target.getReturn().getVariableStorage().size())
        ? contract(target) : null;
  }

  private static ValueExpression tree(DartSsaValues.Loads loads, Varnode node, int depth, int[] budget) {
    int width = node.getSize();
    if (--budget[0] < 0 || depth >= 12)
      return new ValueExpression("unknown", width, "SSA expression limit", "", List.of());
    if (node.isConstant())
      return new ValueExpression("constant", width, "0x" + Long.toUnsignedString(node.getOffset(), 16), "", List.of());
    var op = node.getDef();
    if (op == null) {
      if (node.getHigh() instanceof ghidra.program.model.pcode.HighParam parameter) {
        // SUBPIECE has to remain an operation; a partial input is not a full
        // pointer merely because it shares a HighParam with a tagged value.
        var storage = parameter.getSymbol().getStorage();
        return new ValueExpression("parameter", width,
            parameter.getSlot() + ":" + storage.getSerializationString(), "", List.of());
      }
      return new ValueExpression("input", width, node.getAddress().toString(), "", List.of());
    }
    String site = op.getSeqnum().getTarget().toString();
    if (op.getOpcode() == PcodeOp.CALL || op.getOpcode() == PcodeOp.CALLIND)
      return new ValueExpression("call", width, "result", site, List.of());
    if (op.getOpcode() == PcodeOp.CPOOLREF)
      return new ValueExpression("cpool", width, "CPOOLREF", site, List.of());
    if (op.getOpcode() == PcodeOp.COPY || op.getOpcode() == PcodeOp.CAST)
      return tree(loads, op.getInput(0), depth + 1, budget);
    if (op.getOpcode() == PcodeOp.LOAD) {
      var stored = loads.storedValue(op);
      if (stored != null) return new ValueExpression("stored", width, "store-to-load",
          stored.getSeqnum().getTarget().toString(), List.of(tree(loads, stored.getInput(2), depth + 1, budget)));
    }
    if (!Set.of(PcodeOp.LOAD, PcodeOp.MULTIEQUAL, PcodeOp.INT_ZEXT, PcodeOp.INT_SEXT,
        PcodeOp.SUBPIECE, PcodeOp.PIECE, PcodeOp.INT_ADD, PcodeOp.INT_SUB,
        PcodeOp.PTRADD, PcodeOp.PTRSUB, PcodeOp.INT_MULT, PcodeOp.INT_AND,
        PcodeOp.INT_OR, PcodeOp.INT_XOR, PcodeOp.INT_LEFT, PcodeOp.INT_RIGHT,
        PcodeOp.INT_SRIGHT).contains(op.getOpcode()))
      return new ValueExpression("unknown", width, op.getMnemonic(), site, List.of());
    var inputs = new ArrayList<ValueExpression>();
    for (var input : op.getInputs()) inputs.add(tree(loads, input, depth + 1, budget));
    return new ValueExpression(op.getOpcode() == PcodeOp.LOAD ? "load"
        : op.getOpcode() == PcodeOp.MULTIEQUAL ? "alternatives" : "operation",
        width, op.getMnemonic(), site, List.copyOf(inputs));
  }

  /** Small read-only SSA expression. Stop at calls and preserve widths, loads
   * and conversions rather than treating a declared class as an exact CID.
   */
  private static String expression(Program program, Varnode node, int depth) {
    if (node.isConstant()) return "0x" + Long.toUnsignedString(node.getOffset(), 16);
    var op = node.getDef();
    if (op == null || depth >= 6) {
      if (node.getHigh() instanceof ghidra.program.model.pcode.HighParam parameter)
        return "arg[" + parameter.getSlot() + "]:" + node.getSize();
      var register = program.getRegister(node.getAddress(), node.getSize());
      return register != null ? register.getName() : node.getAddress() + ":" + node.getSize();
    }
    if (op.getOpcode() == PcodeOp.CALL || op.getOpcode() == PcodeOp.CALLIND)
      return "result@" + op.getSeqnum().getTarget();
    if (op.getOpcode() == PcodeOp.CPOOLREF) {
      var evidence = DartConstantPool.evidence(program, op.getSeqnum().getTarget());
      if (evidence.isStringLiteral()) return JSON.toJson(evidence.value());
      if (evidence.liftable()) return evidence.value();
    }
    if (op.getOpcode() == PcodeOp.COPY || op.getOpcode() == PcodeOp.CAST)
      return expression(program, op.getInput(0), depth + 1);
    var inputs = new ArrayList<String>();
    int first = op.getOpcode() == PcodeOp.LOAD ? 1 : 0;
    for (int i = first; i < Math.min(op.getNumInputs(), first + 3); i++)
      inputs.add(expression(program, op.getInput(i), depth + 1));
    if (op.getNumInputs() > first + 3) inputs.add("...");
    return op.getMnemonic() + node.getSize() + "(" + String.join(", ", inputs) + ")";
  }

  /** Literal arguments only; do not recursively expand an entire call graph. */
  private static String literal(Program program, Varnode node) {
    for (int depth = 0; depth < 12 && node.getDef() != null; depth++) {
      var op = node.getDef();
      if (op.getOpcode() == PcodeOp.CPOOLREF) {
        var evidence = DartConstantPool.evidence(program, op.getSeqnum().getTarget());
        return evidence.isStringLiteral() ? evidence.value() : null;
      }
      if (op.getOpcode() != PcodeOp.COPY && op.getOpcode() != PcodeOp.CAST) break;
      node = op.getInput(0);
    }
    return null;
  }

  /**
   * Give a transparent intermediate a native name, not an opaque userop.
   * Use the decompiler's own storage when available. Symbol-less physical
   * register results can be named at their defining instruction; symbol-less
   * unique temporaries stay inline. Ambiguous or occupied storage is skipped.
   */
  private static void nameHeapBases(Program program, Function function, HighFunction high,
      DartFunctionFacts writer, TaskMonitor monitor) throws CancelledException {
    var operations = high.getPcodeOps();
    while (operations.hasNext()) {
      monitor.checkCancelled();
      var op = operations.next();
      // Name the decoder's arithmetic intermediate, not an architectural
      // register assignment. Older SDKs build the packed barrier mask with
      // LSL HBS,HBS,#32; naming that state update "heap_base" is misleading.
      if (!DartSsaValues.isHeapBase(program, op) || !op.getOutput().isUnique()
          || op.getOutput().getSize() != 8
          || !function.getBody().contains(op.getSeqnum().getTarget())) continue;
      writer.name(high, op.getOutput(), "heap_base", null);
    }
  }

  private static void add(Set<Use> uses, DartSsaValues values, PcodeOp op, String kind,
      int input, int width) throws CancelledException {
    add(uses, values, op, kind, input, width, input);
  }

  private static void add(Set<Use> uses, DartSsaValues values, PcodeOp op, String kind,
      int input, int width, int operand) throws CancelledException {
    for (var term : values.read(op.getInput(operand))) {
      uses.add(new Use(op.getSeqnum().getTarget().toString(), op.getSeqnum().getTime(),
          kind, input, width, term.origin(), term.value()));
    }
  }

  private static void directMemory(Program program, Set<Use> uses, Set<Link> links,
      PcodeOp op) {
    var instruction = program.getListing().getInstructionAt(op.getSeqnum().getTarget());
    if (instruction == null) return;
    boolean load = false;
    boolean store = false;
    for (var raw : instruction.getPcode()) {
      load |= raw.getOpcode() == PcodeOp.LOAD;
      store |= raw.getOpcode() == PcodeOp.STORE;
    }
    // High P-code represents a direct global load/store as an address-tied
    // variable, rather than LOAD/STORE. Exclude synthetic call/exit SSA copies.
    if (load) {
      for (int i = 0; i < op.getNumInputs(); i++) {
        var node = op.getInput(i);
        if (memoryNode(program, node)) {
          uses.add(new Use(instruction.getAddress().toString(), op.getSeqnum().getTime(),
              "read", i, node.getSize(), null, node.getOffset()));
          boundedLinks(program, links, op, "read", node.getSize(),
              Set.of(new Term(null, node.getOffset())));
        }
      }
    }
    var node = op.getOutput();
    if (store && node != null && memoryNode(program, node)) {
      uses.add(new Use(instruction.getAddress().toString(), op.getSeqnum().getTime(),
          "write", -1, node.getSize(), null, node.getOffset()));
      boundedLinks(program, links, op, "write", node.getSize(),
          Set.of(new Term(null, node.getOffset())));
    }
  }

  private static boolean memoryNode(Program program, Varnode node) {
    return node.isAddress() && node.isAddrTied() && node.getAddress().getAddressSpace()
        .equals(program.getAddressFactory().getDefaultAddressSpace());
  }

  private static void memoryLinks(Program program, Set<Link> links, DartSsaValues values,
      PcodeOp op, String kind, int width) throws CancelledException {
    var space = program.getAddressFactory().getDefaultAddressSpace();
    if (!op.getInput(0).isConstant() || op.getInput(0).getOffset() != space.getSpaceID()) return;
    boundedLinks(program, links, op, kind, width, values.read(op.getInput(1)));
  }

  private static void boundedLinks(Program program, Set<Link> links, PcodeOp op,
      String kind, int width, Set<Term> targets) {
    var candidates = new ArrayList<Link>();
    for (var term : targets) {
      if (term.origin() != null) return;
      Address address = program.getAddressFactory().getDefaultAddressSpace().getAddress(term.value());
      var block = program.getMemory().getBlock(address);
      try {
        if (width < 1 || block == null || !block.contains(address.addNoWrap(width - 1))) return;
      } catch (AddressOverflowException e) {
        return;
      }
      candidates.add(new Link(op.getSeqnum().getTarget().toString(), address.toString(), kind));
    }
    links.addAll(candidates);
  }
}
