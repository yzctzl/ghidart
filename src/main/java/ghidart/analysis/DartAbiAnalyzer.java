/**
 * Recover managed Dart call contracts using Ghidra's decompiler.
 *
 * The compiler spec supplies candidate storage and clobber rules; Ghidra's
 * parameter-identification command recovers actual inputs across the call graph.
 * A bounded return supplement handles invariant NULL_REG and known forwarded
 * results, rejecting ambiguous paths and later writes to result registers.
 * Runtime contracts are prepared bottom-up. A narrowly scoped official
 * callfixup exposes a proved RuntimeStub's actual decoded stack side effects;
 * it does not maintain handwritten instruction semantics. Whole-program
 * recovery remains opt-in; bytes and the debugger's register view are unchanged.
 */
package ghidart.analysis;

import ghidart.target.DartTarget;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.cmd.function.DecompilerParameterIdCmd;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.util.importer.MessageLog;
import ghidra.framework.options.Options;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.block.BasicBlockModel;
import ghidra.program.model.data.DoubleDataType;
import ghidra.program.model.data.Undefined;
import ghidra.program.model.data.Undefined8DataType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Parameter;
import ghidra.program.model.listing.ParameterImpl;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.VariableStorage;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.util.AcyclicCallGraphBuilder;
import ghidra.util.exception.CancelledException;
import ghidra.util.exception.InvalidInputException;
import ghidra.util.task.TaskMonitor;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;

/** Uses Ghidra's own call-graph recovery, without imported function signatures. */
public final class DartAbiAnalyzer {
  private boolean inferMemoryShapes;
  private int timeoutSeconds = 20;

  public String getName() { return "Dart ABI"; }

  public boolean canAnalyze(Program program) {
    return DartTarget.supports(program);
  }

  public boolean getDefaultEnablement(Program program) {
    // A whole AOT image can contain hundreds of thousands of functions. Keep
    // whole-program decompilation explicit while the ABI is being validated.
    return false;
  }

  public void registerOptions(Options options, Program program) {
    DartOptions.registerAbi(options);
  }

  public void optionsChanged(Options options, Program program) {
    timeoutSeconds = DartOptions.timeout(options);
    inferMemoryShapes = options.getBoolean(DartOptions.MEMORY_OPTION, false);
  }

  public boolean added(Program program, AddressSetView entries, TaskMonitor monitor, MessageLog log)
      throws CancelledException {
    try (var output = new DartAnalysisLog(program, log)) {
      return analyze(program, entries, monitor, output.messages());
    }
  }

  /** Interactive tasks expand around each selected function. Scripts using added()
   * supply exact entries and go directly to prepare().
   */
  static boolean prepareSelection(Program program, Iterable<Function> roots, Options options,
      TaskMonitor monitor, MessageLog log) throws CancelledException {
    var scope = new AddressSet();
    for (var root : roots) scope.add(localCallGraph(program, root, monitor, log));
    return prepare(program, scope, options, monitor, log);
  }

  static boolean prepare(Program program, AddressSetView entries, Options options,
      TaskMonitor monitor, MessageLog log) throws CancelledException {
    var abi = new DartAbiAnalyzer();
    abi.optionsChanged(options, program);
    return abi.added(program, entries, monitor, log);
  }

  /** Prepare a small caller neighbourhood for interactive analysis, not the whole App.
   * Ghidra's dependency builder orders only the supplied entries; it does not
   * include their callees. Unprepared callees otherwise lose live call inputs.
   * Refresh our provisional callees, preserving independently analyzed functions.
   */
  public static AddressSet localCallGraph(Program program, Function root,
      TaskMonitor monitor, MessageLog log) throws CancelledException {
    final int depthLimit = 4;
    final int functionLimit = 128;
    var entries = new AddressSet(root.getEntryPoint());
    var frontier = java.util.List.of(root);
    boolean bounded = false;
    for (int depth = 0; depth <= depthLimit && !frontier.isEmpty(); depth++) {
      var next = new java.util.TreeMap<Address, Function>();
      for (var caller : frontier) {
        monitor.checkCancelled();
        for (var callee : caller.getCalledFunctions(monitor)) {
          if (!callee.isExternal() && !callee.isThunk()
              && !entries.contains(callee.getEntryPoint()) && automatic(callee)
              && DartFunctionFacts.needsPreparation(program, callee)) {
            next.put(callee.getEntryPoint(), callee);
          }
        }
      }
      if (depth == depthLimit) {
        bounded |= !next.isEmpty();
        break;
      }
      var added = new ArrayList<Function>();
      for (var callee : next.values()) {
        if (entries.getNumAddresses() == functionLimit) { bounded = true; break; }
        entries.add(callee.getEntryPoint());
        added.add(callee);
      }
      frontier = added;
    }
    log.appendMsg("Dart ABI", "Interactive scope: " + entries.getNumAddresses()
        + " functions, up to " + depthLimit + " callee levels. "
        + (bounded ? "Unprepared callees remain outside this scope; select them for deeper analysis."
            : "Full callee analyses and explicit signatures are preserved."));
    return entries;
  }

  private boolean analyze(Program program, AddressSetView entries, TaskMonitor monitor,
      MessageLog log) throws CancelledException {
    var graph = new AcyclicCallGraphBuilder(program, entries, true).getDependencyGraph(monitor);
    var bottomUp = new ArrayList<Function>();
    while (!graph.isEmpty()) {
      monitor.checkCancelled();
      Address entry = graph.pop();
      Function function = entry == null ? null
          : program.getFunctionManager().getFunctionAt(entry);
      if (function != null) {
        bottomUp.add(function);
      }
    }
    var flowEntries = new AddressSet();
    for (var function : bottomUp) flowEntries.add(function.getEntryPoint());
    int noReturns = DartFunctionAnalyzer.recoverNoReturns(program, flowEntries, monitor);
    log.appendMsg(getName(), noReturns + " machine-proved no-return contracts recovered.");
    // Discard only unchanged hints owned by the optional memory-shape pass.
    // This also revokes stale hints when the option is subsequently disabled.
    var unreadableTypes = new HashSet<Address>();
    for (var function : bottomUp) {
      DartFunctionFacts.invalidate(program, function);
      if (!DartMemoryShapes.restore(program, function, log)) {
        unreadableTypes.add(function.getEntryPoint());
      }
    }
    // Recover Dart AOT IndirectGotoInstr PP Int32 TypedData switch jump tables
    // before skipping incomplete CFGs, so already-imported functions with switch
    // tables recover their full CFG and return values.
    int switches = DartSwitchTables.recoverForFunctions(program, bottomUp, monitor);
    if (switches != 0) {
      log.appendMsg(getName(), switches + " Dart TypedData switch jump tables recovered.");
    }
    // An unresolved successor makes return/parameter inference incomplete.
    // Keep its conservative ABI and warning instead of publishing a precise
    // signature inferred only from the visible subset of paths.
    var safeEntries = new AddressSet(entries);
    int incomplete = 0;
    var iterator = bottomUp.iterator();
    while (iterator.hasNext()) {
      Function function = iterator.next();
      if (unreadableTypes.contains(function.getEntryPoint())) {
        safeEntries.delete(function.getEntryPoint(), function.getEntryPoint());
        iterator.remove();
        continue;
      }
      if (DartFunctionAnalyzer.incomplete(function)) {
        safeEntries.delete(function.getEntryPoint(), function.getEntryPoint());
        iterator.remove();
        incomplete++;
      }
    }
    log.appendMsg(getName(), incomplete + " incomplete CFGs left without inferred signatures.");
    if (bottomUp.isEmpty() && !unreadableTypes.isEmpty()) return true;
    // Recover any missing non-patchable PP Code.entry_point_ (+7) indirect
    // call overrides (including cross-scope VM stubs in older databases)
    // before collecting helper roles and callsite contracts.
    DartPoolReferences.recoverIndirectCodeCalls(program, bottomUp, monitor);
    // L1 derives helper contracts from code. L2 roots and b4a Code owners
    // can supply independent evidence for those same physical models.
    var helperRoles = DartStubContracts.helperRoles(program, bottomUp, monitor);
    var arguments = new DartArgumentCalls(program);
    int helpers = DartThreadCalls.recoverContracts(program, bottomUp, monitor, log, helperRoles, arguments);
    log.appendMsg(getName(), helpers + " SDK helper call contracts recovered.");
    int runtimeCalls = 0;
    for (Function function : bottomUp) {
      try {
        runtimeCalls += DartRuntimeCalls.recover(program, function, timeoutSeconds, monitor);
      } catch (InvalidInputException e) {
        log.appendMsg(getName(), "Runtime contract rejected at " + function.getEntryPoint()
            + ": " + e.getMessage());
      }
    }
    // Keep unresolved Thread calls indirect. A helper's ABI evidence does not
    // establish the runtime-initialized destination address of a Thread field.
    log.appendMsg(getName(), runtimeCalls + " proved RuntimeEntry call sites recovered.");
    // Reopen automatic prototypes so a corrected helper contract can remove
    // stale inputs. An automatic void return must not lock yesterday's inferred
    // parameters as well. Keep its existing type as an unlocked starting point;
    // native recovery may revise it. Preserve imported/user signatures completely.
    var automaticBefore = new HashSet<Address>();
    for (Function function : bottomUp) {
      monitor.checkCancelled();
      if (automatic(function)) automaticBefore.add(function.getEntryPoint());
      if (function.getSignatureSource() == SourceType.ANALYSIS && automatic(function)) {
        if ("__thiscall".equals(function.getCallingConventionName())) {
          try {
            function.setCallingConvention("__dart");
          } catch (InvalidInputException e) {
            throw new IllegalStateException(e);
          }
        }
        function.setSignatureSource(SourceType.DEFAULT);
        if (!function.getReturnType().isEquivalent(ghidra.program.model.data.VoidDataType.dataType)) {
          try {
            function.setReturnType(ghidra.program.model.data.DataType.DEFAULT, SourceType.DEFAULT);
          } catch (InvalidInputException e) {
            throw new IllegalStateException(e);
          }
        }
      }
    }
    // Structurally proved stub/setter returns are authoritative over native
    // void inference and keep callsites typed before Parameter ID runs.
    int structural = DartStubContracts.provedReturns(program, bottomUp, monitor);
    log.appendMsg(getName(), structural + " structurally proved return contracts applied.");
    // Validated Code ownership can independently prove an allocation stub's x0 result.
    // This supplies no argument count and is absent in the L1-only path.
    DartStubContracts.allocationReturns(program, bottomUp, monitor);
    preparePairResults(program, bottomUp, monitor, log);
    var nativeRecovery = new DecompilerParameterIdCmd(
        getName(), safeEntries, SourceType.DEFAULT, true, false, timeoutSeconds);
    if (!nativeRecovery.applyTo(program, monitor)) {
      log.appendMsg(getName(), nativeRecovery.getStatusMsg());
      return false;
    }
    monitor.checkCancelled();
    for (Function function : bottomUp) {
      // HighFunctionDBUtil can synthesize a collision-avoiding name (e.g.
      // param_2_00) with source USER_DEFINED when an automatic signature's
      // parameter layout changes. Only functions that were entirely automatic
      // before Parameter ID may have those generated names reclassified.
      if (automaticBefore.contains(function.getEntryPoint())) {
        for (var parameter : function.getParameters()) {
          if (parameter.getSource() == SourceType.USER_DEFINED) {
            parameter.getSymbol().setSource(SourceType.ANALYSIS);
          }
        }
      }
      DartFunctionFacts.markAbiPrepared(program, function);
    }

    // Resolve the output bank before validating descriptor overrides.
    int floating = recoverFloatingReturns(program, bottomUp, monitor, log);
    if (floating != 0) log.appendMsg(getName(), floating + " managed double returns recovered.");

    // Native liveness recovery can discard CALL results and invariant NULL_REG
    // values. Supplement only locally proved managed return contracts, after
    // native parameter recovery. This supplement changes only return metadata.
    // Native analysis can reopen automatic allocation prototypes. Restore
    // proved physical results before callers query them, not after forwarding.
    int allocations = DartStubContracts.allocationReturns(program, bottomUp, monitor);
    int recovered = 0;
    monitor.initialize(bottomUp.size(), "Checking managed return contracts");
    try (var contracts = new ReturnContracts(program, timeoutSeconds, monitor)) {
      for (Function function : bottomUp) {
        monitor.checkCancelled();
        Address entry = function.getEntryPoint();
        monitor.increment();
        monitor.setMessage(getName() + ": checking returns at " + entry);
        try {
          Parameter result;
          if (consumedAsWord(function)) {
            result = new ParameterImpl(Parameter.RETURN_NAME, Undefined8DataType.dataType,
                contracts.word, program);
          } else if (eligible(function)) {
            result = managedResult(program, function, contracts, monitor);
            if (result == null) result = contracts.forwardedResult(function);
            if (result == null) result = contracts.provedRegisterReturn(function);
            if (result == null) result = contracts.suspendableWordResult(function);
          } else if (eligibleVoid(function)) {
            result = contracts.provedRegisterReturn(function);
            if (result == null) result = contracts.suspendableWordResult(function);
          } else continue;
          if (result != null) {
            function.setReturn(result.getDataType(), result.getVariableStorage(), SourceType.ANALYSIS);
            recovered++;
          }
        } catch (InvalidInputException e) {
          log.appendMsg(getName(), "Return contract rejected at " + entry + ": " + e.getMessage());
        }
      }
    }
    int restored = DartStubContracts.provedReturns(program, bottomUp, monitor);
    // Complete deferred descriptor layouts after return contracts settle so
    // callees whose word result came from ReturnContracts match the model.
    arguments.completeLayouts(safeEntries, monitor, log);
    if (allocations != 0) {
      log.appendMsg(getName(), allocations + " L2-proved allocation return locations restored.");
    }
    if (restored != 0) {
      log.appendMsg(getName(), restored + " structurally proved return contracts restored.");
    }
    if (inferMemoryShapes) {
      int shapes = DartMemoryShapes.recover(program, bottomUp, timeoutSeconds, monitor, log);
      log.appendMsg(getName(), shapes + " observed parameter memory shapes recovered; "
          + "these are access types, not Dart classes.");
    }
    log.appendMsg(getName(), "Native parameter recovery completed; " + recovered
        + " managed return contracts recovered. User/imported signatures were preserved.");
    return true;
  }

  // A user may have edited only one parameter or the return type.
  static boolean automatic(Function function) {
    if (function.getSignatureSource().isHigherPriorityThan(SourceType.ANALYSIS)
        || function.getReturn().getSource().isHigherPriorityThan(SourceType.ANALYSIS)) return false;
    for (var parameter : function.getParameters()) {
      if (parameter.getSource().isHigherPriorityThan(SourceType.ANALYSIS)) return false;
    }
    return true;
  }

  // MakePairInstr binds both tagged values to the two SDK return
  // registers. Keep this model out of normal Parameter ID: a volatile
  // scratch register can otherwise become a spurious second output.
  private static void preparePairResults(Program program, java.util.List<Function> functions,
      TaskMonitor monitor, MessageLog log) throws CancelledException {
    var model = program.getCompilerSpec().getCallingConvention("__dart_pair");
    if (model == null) return;
    var result = Undefined.getUndefinedDataType(16);
    var word = Undefined8DataType.dataType;
    var slots = model.getStorageLocations(program,
        new ghidra.program.model.data.DataType[] {result, word, word}, true, false);
    if (!slots[0].isCompoundStorage()) return;
    var parts = slots[0].getVarnodes();
    for (var function : functions) {
      monitor.checkCancelled();
      if (!automatic(function) || function.isThunk()) continue;
      boolean prior = "__dart_pair".equals(function.getCallingConventionName());
      if (!prior && function.getCallingConvention() != null
          && !"__dart".equals(function.getCallingConventionName())) continue;
      var use = function.hasNoReturn() ? PairUse.NONE : pairUse(function, parts, monitor);
      boolean permutation = use != PairUse.NONE && forwardsBothInputs(function, slots, parts);
      boolean used = use == PairUse.BOTH || permutation;
      try {
        if (permutation) {
          var ret = new ghidra.program.model.listing.ReturnParameterImpl(result, program);
          function.updateFunction("__dart_pair", ret, Function.FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS,
              false, SourceType.ANALYSIS, new ParameterImpl(null, word, program), new ParameterImpl(null, word, program));
        } else if (prior != used) {
          function.setCallingConvention(used ? "__dart_pair" : "__dart");
        }
      } catch (InvalidInputException | ghidra.util.exception.DuplicateNameException e) {
        log.appendMsg("Dart ABI", "Pair contract rejected at " + function.getEntryPoint() + ": " + e.getMessage());
      }
    }
  }

  // A register can be both an input and the second output. Native
  // liveness misses a pass-through with no write. Accept only a complete
  // straight-line permutation of the first two inputs.
  private static boolean forwardsBothInputs(Function function, VariableStorage[] slots, Varnode[] parts) {
    var inputs = new HashMap<Varnode, Integer>();
    inputs.put(slots[1].getFirstVarnode(), 1);
    inputs.put(slots[2].getFirstVarnode(), 2);
    var at = function.getProgram().getListing().getInstructionAt(function.getEntryPoint());
    while (at != null && function.getBody().contains(at.getAddress())) {
      var ops = at.getPcode();
      if (at.getFlowType().isTerminal()) {
        return java.util.Arrays.stream(ops).anyMatch(op -> op.getOpcode() == PcodeOp.RETURN)
            && inputs.containsKey(parts[0]) && inputs.containsKey(parts[1])
            && !inputs.get(parts[0]).equals(inputs.get(parts[1]));
      }
      if (!at.getFlowType().isFallthrough() || ops.length != 1 || ops[0].getOpcode() != PcodeOp.COPY
          || !inputs.containsKey(ops[0].getInput(0))) return false;
      inputs.put(ops[0].getOutput(), inputs.get(ops[0].getInput(0)));
      at = function.getProgram().getListing().getInstructionAt(at.getFallThrough());
    }
    return false;
  }

  // Separate callers may read unrelated temporaries. In that case require
  // a matching permutation of two independent inputs in the callee.
  enum PairUse { NONE, LOW, HIGH, SPLIT, BOTH }

  private static PairUse pairUse(Function function, Varnode[] parts, TaskMonitor monitor)
      throws CancelledException {
    var program = function.getProgram();
    boolean lowUsed = false;
    boolean highUsed = false;
    for (var ref : program.getReferenceManager().getReferencesTo(function.getEntryPoint())) {
      monitor.checkCancelled();
      if (!ref.getReferenceType().isCall()) continue;
      var call = program.getListing().getInstructionAt(ref.getFromAddress());
      if (call == null || !call.getFlowType().isCall() || call.getFlowType().isComputed()
          || call.getFallThrough() == null) continue;
      var caller = program.getFunctionManager().getFunctionContaining(call.getAddress());
      if (caller == null) continue;
      var use = pairUseAt(caller, call, parts);
      if (use == PairUse.BOTH) return use;
      lowUsed |= use == PairUse.LOW;
      highUsed |= use == PairUse.HIGH;
    }
    return lowUsed && highUsed ? PairUse.SPLIT : PairUse.NONE;
  }

  // A computed call can prove both words locally, but cannot combine
  // separate consumers unless they are known to call the same body.
  static PairUse pairUseAt(Function caller, Instruction call, Varnode[] parts) {
    var program = caller.getProgram();
    if (call.getFallThrough() == null
        || (DartRuntimeCalls.hasOverride(program, caller, call.getAddress())
            && !DartThreadCalls.isHeuristicDispatch(program, caller, call.getAddress())))
      return PairUse.NONE;
    var first = program.getListing().getInstructionAt(call.getFallThrough());
    var refs = program.getReferenceManager();
    if (first == null || !first.getFlowType().isFallthrough()
        || !caller.getBody().contains(first.getAddress()) || refs.hasReferencesTo(first.getAddress()))
      return PairUse.NONE;
    var low = copyDestination(first, parts[1]);
    var dest = low != null ? low : copyDestination(first, parts[0]);
    var other = low != null ? parts[0] : parts[1];
    if (dest == null || dest.intersects(other)) return PairUse.NONE;
    var next = first.getNext();
    if (next != null && next.getAddress().equals(first.getFallThrough())
        && caller.getBody().contains(next.getAddress()) && !refs.hasReferencesTo(next.getAddress())) {
      var second = copyDestination(next, other);
      if (second != null && !dest.intersects(second)) return PairUse.BOTH;
    }
    return low != null ? PairUse.LOW : PairUse.HIGH;
  }

  private static Varnode copyDestination(Instruction instruction, Varnode source) {
    var ops = instruction.getPcode();
    return ops.length == 1 && ops[0].getOpcode() == PcodeOp.COPY
        && source.equals(ops[0].getInput(0)) && ops[0].getOutput().isRegister() ? ops[0].getOutput() : null;
  }

  // Parameter ID can join two volatile outputs of a forwarded call. Treat
  // this as a word only when all visible direct consumers immediately copy
  // the low word over the high one. A real unboxed record can use both.
  static boolean consumedAsWord(Function function) {
    var program = function.getProgram();
    var storage = function.getReturn().getVariableStorage();
    if (function.hasNoReturn() || function.getSignatureSource() != SourceType.ANALYSIS
        || !storage.isCompoundStorage() || !automatic(function) || !Undefined.isUndefinedArray(function.getReturnType())
        || "__dart_pair".equals(function.getCallingConventionName())) {
      return false;
    }
    // Legacy ARM64 databases could join x1:x0 under the default convention.
    var model = program.getCompilerSpec().getCallingConvention("__dart_pair");
    if (model == null || !storage.equals(model.getStorageLocations(program,
        new ghidra.program.model.data.DataType[] {function.getReturnType()}, true, false)[0])) return false;
    var parts = storage.getVarnodes();
    var refs = program.getReferenceManager().getReferencesTo(function.getEntryPoint());
    boolean seen = false;
    for (var ref : refs) {
      if (!ref.getReferenceType().isCall()) continue;
      var call = program.getListing().getInstructionAt(ref.getFromAddress());
      if (call == null || call.getFlowType().isComputed() || call.getFallThrough() == null) return false;
      var next = program.getListing().getInstructionAt(call.getFallThrough());
      if (next == null) return false;
      if (!parts[0].equals(copyDestination(next, parts[1]))) return false;
      seen = true;
    }
    if (!seen) return false;

    // A caller is free to discard the second field of a Record. Also
    // require a forwarded result at every exit, with neither part defined
    // locally (FlowGraph::InsertRecordBoxing and MakePairInstr).
    boolean forwarded = false;
    for (var ret : program.getListing().getInstructions(function.getBody(), true)) {
      if (!ret.getFlowType().isTerminal()) continue;
      if (java.util.Arrays.stream(ret.getPcode()).noneMatch(op -> op.getOpcode() == PcodeOp.RETURN)
          || !forwardsCall(function, ret, parts)) return false;
      forwarded = true;
    }
    return forwarded;
  }

  private static boolean forwardsCall(Function function, Instruction cursor, Varnode[] parts) {
    var refs = function.getProgram().getReferenceManager();
    while (!refs.hasReferencesTo(cursor.getAddress())) {
      var previous = cursor.getPrevious();
      if (previous == null || !cursor.getAddress().equals(previous.getFallThrough())
          || !function.getBody().contains(previous.getAddress())) return false;
      if (previous.getFlowType().isCall()) return true;
      if (!previous.getFlowType().isFallthrough()) return false;
      for (var op : previous.getPcode()) {
        var out = op.getOutput();
        if (out != null && (out.intersects(parts[0]) || out.intersects(parts[1]))) return false;
      }
      cursor = previous;
    }
    return false;
  }

  private static boolean eligible(Function function) {
    return eligibleAutomaticReturn(function)
        && function.getReturn().getVariableStorage().isUnassignedStorage();
  }

  private static boolean eligibleVoid(Function function) {
    return eligibleAutomaticReturn(function)
        && function.getReturn().getVariableStorage().isVoidStorage();
  }

  private static boolean eligibleAutomaticReturn(Function function) {
    return function != null && !function.isExternal() && !function.hasNoReturn()
        && !DartFunctionAnalyzer.incomplete(function)
        && function.getSignatureSource().isLowerOrEqualPriorityThan(SourceType.ANALYSIS)
        && automatic(function)
        && function.getReturn().getSource().isLowerOrEqualPriorityThan(SourceType.ANALYSIS);
  }

  /** Native Parameter ID records the physical return storage even when the
   * source type is still unknown. In the managed ABI the 8-byte floating
   * result register is only used by an unboxed double; undefined8 in that
   * storage is not a word and must not make callers read the integer bank.
   */
  private static int recoverFloatingReturns(Program program,
      java.util.List<Function> functions, TaskMonitor monitor, MessageLog log) throws CancelledException {
    var floating = DartTarget.resultStorage(program, DoubleDataType.dataType);
    if (!floating.isRegisterStorage() || floating.size() != 8) return 0;
    int changed = 0;
    for (Function function : functions) {
      monitor.checkCancelled();
      if (function == null || function.isExternal() || function.isThunk()
          || function.hasNoReturn() || DartFunctionAnalyzer.incomplete(function)
          || !automatic(function)) continue;
      var convention = function.getCallingConventionName();
      if (convention != null && !"__dart".equals(convention)) continue;
      if (!floating.equals(function.getReturn().getVariableStorage())
          || function.getReturnType().getLength() != 8
          || !Undefined.isUndefined(function.getReturnType())) continue;
      try {
        function.setReturn(DoubleDataType.dataType, floating, SourceType.ANALYSIS);
        changed++;
      } catch (InvalidInputException e) {
        log.appendMsg("Dart ABI", "Double return rejected at " + function.getEntryPoint() + ": " + e.getMessage());
      }
    }
    return changed;
  }

  private static Parameter managedResult(Program program, Function function,
      ReturnContracts contracts, TaskMonitor monitor)
      throws CancelledException, InvalidInputException {
    Parameter result = null;
    var pending = new ArrayDeque<Address>();
    var visited = new HashSet<Address>();
    pending.add(function.getEntryPoint());
    while (!pending.isEmpty()) {
      monitor.checkCancelled();
      Address address = pending.removeFirst();
      if (!visited.add(address)) {
        continue;
      }
      if (!contracts.body(function).contains(address)) {
        return null;
      }
      Instruction instruction = program.getListing().getInstructionAt(address);
      if (instruction == null) {
        return null;
      }
      boolean returns = false;
      for (PcodeOp operation : instruction.getPcode()) {
        returns |= operation.getOpcode() == PcodeOp.RETURN;
      }
      if (returns) {
        Parameter candidate = resultAtReturn(program, function, instruction, contracts, monitor);
        if (candidate == null || (result != null
            && (!result.getVariableStorage().equals(candidate.getVariableStorage())
                || !result.getDataType().isEquivalent(candidate.getDataType())))) {
          return null;
        }
        result = candidate;
        continue;
      }
      // A payload can include an earlier dispatch entry and cold blocks. Only
      // paths reachable from the function's normal entry constrain its return.
      var flow = instruction.getFlowType();
      if (flow.isJump()) {
        Address[] targets = instruction.getFlows();
        if (targets.length == 0) {
          return null;
        }
        for (Address target : targets) {
          pending.add(target);
        }
      } else if (flow.isTerminal()) {
        // A throw path has no result to merge with ordinary returns. A tail
        // call marked CALL_RETURN, however, may still return to our caller.
        if (flow.isCall() && contracts.noReturn(function, instruction)) continue;
        return null;
      }
      if (instruction.getFallThrough() != null) {
        pending.add(instruction.getFallThrough());
      }
    }
    return result;
  }

  private static Parameter resultAtReturn(Program program, Function function, Instruction ret,
      ReturnContracts contracts, TaskMonitor monitor)
      throws CancelledException, InvalidInputException {
    return resultBefore(program, function, ret, contracts, monitor, new AddressSet(),
        new HashSet<>(), new int[] {256});
  }

  /** Meet return contracts along actual predecessor edges, never address order. */
  private static Parameter resultBefore(Program program, Function function, Instruction end,
      ReturnContracts contracts, TaskMonitor monitor, AddressSet killed, HashSet<Address> path, int[] budget)
      throws CancelledException, InvalidInputException {
    var block = contracts.blocks.getFirstCodeBlockContaining(end.getAddress(), monitor);
    // This is a local supplement, not a second whole-function dataflow engine.
    // A cycle or excessive predecessor depth remains unknown; Ghidra's normal
    // parameter/return analysis is still authoritative for those cases.
    if (block == null || --budget[0] < 0 || path.size() >= 64
        || !path.add(block.getMinAddress())) {
      return null;
    }
    var instructions = program.getListing().getInstructions(block, false);
    while (instructions.hasNext()) {
      monitor.checkCancelled();
      Instruction instruction = instructions.next();
      if (instruction.getAddress().compareTo(end.getAddress()) > 0) {
        continue;
      }
      if (!contracts.body(function).contains(instruction.getAddress())) {
        return null;
      }
      if (instruction.getFlowType().isCall()) {
        Parameter result;
        var override = contracts.override(function, instruction);
        if (override != null) {
          var model = program.getCompilerSpec().getCallingConvention(override.getCallingConventionName());
          if (model == null || override.hasNoReturn()) return null;
          if (override.getReturnType().isEquivalent(ghidra.program.model.data.VoidDataType.dataType)) {
            // A void helper can preserve a result computed before the call.
            // Use its compiler model, not a second hand-maintained save list.
            contracts.killVolatile(killed, model);
            continue;
          }
          var storage = model.getStorageLocations(program,
              new ghidra.program.model.data.DataType[] {override.getReturnType()}, true, false)[0];
          result = new ParameterImpl(Parameter.RETURN_NAME, override.getReturnType(), storage, program);
        } else if (instruction.getFlowType().isComputed()) {
          result = contracts.forwardedIndirectResult(function, instruction);
          if (result == null) return null;
        } else {
          Address[] targets = instruction.getFlows();
          Function callee = targets.length == 1
              ? program.getFunctionManager().getFunctionAt(targets[0]) : null;
          if (callee == null || callee.isExternal() || callee.hasNoReturn()) return null;
          result = contracts.result(callee);
        }
        if (result == null) {
          return null;
        }
        var storage = result.getVariableStorage();
        return contracts.results.contains(storage) && !storage.intersects(killed) ? result : null;
      }
      // Native liveness can discard a copy from the invariant NULL register.
      PcodeOp[] operations = instruction.getPcode();
      if (operations.length == 1 && contracts.copiesNull(operations[0])
          && !contracts.word.intersects(killed)) {
        return new ParameterImpl(Parameter.RETURN_NAME, Undefined8DataType.dataType,
            contracts.word, program);
      }
      for (PcodeOp operation : operations) {
        if (DartPcodeInjectLibrary.isPoolIdentity(program, operation)) continue;
        if (operation.getOpcode() == PcodeOp.CALLOTHER) return null;
        var value = operation.getOutput();
        if (value == null || !value.isRegister()) continue;
        // A new scalar result in either bank makes an earlier result ambiguous.
        if (value.intersects(contracts.scalar)) return null;
      }
      if (instruction.getAddress().equals(function.getEntryPoint())) {
        return null;
      }
    }
    Parameter agreed = null;
    var sources = block.getSources(monitor);
    while (sources.hasNext()) {
      monitor.checkCancelled();
      var edge = sources.next();
      if (!edge.getFlowType().isFallthrough() && !edge.getFlowType().isJump()) {
        return null;
      }
      Instruction predecessor = program.getListing().getInstructionAt(edge.getReferent());
      if (predecessor == null) {
        return null;
      }
      if (!contracts.body(function).contains(predecessor.getAddress())) {
        // A decoded shared tail has predecessors from several functions.
        // Only paths reachable from this entry constrain this function.
        continue;
      }
      Parameter candidate = resultBefore(program, function, predecessor, contracts, monitor,
          new AddressSet(killed), new HashSet<>(path), budget);
      if (candidate == null || (agreed != null
          && (!agreed.getVariableStorage().equals(candidate.getVariableStorage())
              || !agreed.getDataType().isEquivalent(candidate.getDataType())))) {
        return null;
      }
      agreed = candidate;
    }
    return agreed;
  }

  /** Query unselected callees without importing their inferred parameters. */
  private static final class ReturnContracts implements AutoCloseable {
    private final Program program;
    private final TaskMonitor monitor;
    private final BasicBlockModel blocks;
    private final DecompInterface decompiler = new DecompInterface();
    private final HashMap<Address, Parameter> inferred = new HashMap<>();
    private boolean opened;
    private final HashMap<Address, AddressSetView> bodies = new HashMap<>();

    private final int timeoutSeconds;
    private final VariableStorage word;
    private final VariableStorage floating;
    private final java.util.List<VariableStorage> results;
    private final AddressSet scalar = new AddressSet();
    private final Varnode nullValue;
    private final ghidart.snapshot.DartObjectFacts facts;
    private final HashSet<Address> inheritedActive = new HashSet<>();

    ReturnContracts(Program program, int timeoutSeconds, TaskMonitor monitor) {
      this.program = program;
      this.timeoutSeconds = timeoutSeconds;
      this.monitor = monitor;
      this.facts = ghidart.snapshot.DartObjectFacts.open(program);
      blocks = new BasicBlockModel(program);
      word = DartTarget.wordResult(program);
      floating = DartTarget.resultStorage(program, DoubleDataType.dataType);
      // Only preparePairResults may select a joined return. A wrapper
      // forwarding the low field alone must not inherit its callee's pair.
      results = java.util.List.of(word, floating);
      for (var storage : results) {
        for (var part : storage.getVarnodes()) {
          scalar.add(part.getAddress(), part.getAddress().add(part.getSize() - 1));
        }
      }
      var register = program.getRegister("NULL");
      nullValue = register == null ? null : new Varnode(register.getAddress(), register.getNumBytes());
    }

    boolean copiesNull(PcodeOp op) {
      return op.getOpcode() == PcodeOp.COPY && op.getOutput().equals(word.getFirstVarnode())
          && op.getInput(0).equals(nullValue);
    }

    void killVolatile(AddressSet killed, ghidra.program.model.lang.PrototypeModel model) {
      var volatileBytes = new AddressSet(scalar);
      for (var saved : model.getUnaffectedList()) {
        volatileBytes.delete(saved.getAddress(), saved.getAddress().add(saved.getSize() - 1));
      }
      killed.add(volatileBytes);
    }

    ghidra.program.model.listing.FunctionSignature override(Function caller, Instruction call) {
      return resultOverride(caller, call.getAddress());
    }

    // Input-only models need a placeholder output for Ghidra. Never let
    // that placeholder prove a forwarded result or mask a no-return target.
    private ghidra.program.model.listing.FunctionSignature resultOverride(Function caller, Address at) {
      var signature = DartRuntimeCalls.callSignature(program, caller, at);
      return signature != null && DartThreadCalls.blocksResult(program, caller, at, signature)
          ? signature : null;
    }

    // An indirect tail call alone proves no return (void functions with unused
    // results can omit `mov x0, NULL`). Require independent evidence:
    //  1. Machine-level consumption of x0/RAX by a direct caller (up to bounded
    //     tail-forwarding, including callers proved to return a boxed word), OR
    //  2. When no direct callers exist: L2 proof that every Function owning this
    //     Code returns a boxed word (non-void ClosureFunction / FieldInitializer),
    //     OR an ancestor implementation occupying the exact same GDT selector
    //     whose own physical return contract is proved (word or double).
    Parameter forwardedIndirectResult(Function wrapper, Instruction call)
        throws CancelledException, InvalidInputException {
      var signature = DartRuntimeCalls.callSignature(program, wrapper, call.getAddress());
      if (signature != null && DartThreadCalls.blocksResult(program, wrapper, call.getAddress(), signature)) {
        return null;
      }
      if (callerReadsStorage(wrapper, word, 3, new HashSet<>())) {
        return lockedWordResult();
      }
      if (facts == null || hasDirectCaller(wrapper)) return null;
      if (facts.isNonVoidWordCode(wrapper.getEntryPoint())) {
        return lockedWordResult();
      }
      return inheritedDispatchResult(wrapper);
    }

    private Parameter lockedWordResult() throws InvalidInputException {
      // Lock the proved word return so F5 does not drop an untyped CALLIND
      // result back to void when re-decompiling the function.
      return new ParameterImpl(Parameter.RETURN_NAME,
          ghidra.program.model.data.UnsignedLongLongDataType.dataType, word, program);
    }

    private Parameter inheritedDispatchResult(Function wrapper)
        throws CancelledException, InvalidInputException {
      var entry = wrapper.getEntryPoint();
      if (!inheritedActive.add(entry)) return null;
      try {
        var peerGroups = facts.inheritedDispatchImplementations(entry);
        if (peerGroups.isEmpty()) return null;
        VariableStorage agreed = null;
        for (var candidates : peerGroups) {
          VariableStorage groupStorage = null;
          for (var superEntry : candidates) {
            var superFn = program.getFunctionManager().getFunctionAt(superEntry);
            if (superFn == null || superFn.isExternal() || superFn.hasNoReturn()) continue;
            var superRet = peerDispatchResult(superFn);
            if (superRet == null) continue;
            var storage = superRet.getVariableStorage();
            if (storage.isVoidStorage()) return null;
            if (word.equals(storage) || floating.equals(storage)) {
              if (groupStorage != null && !groupStorage.equals(storage)) return null;
              groupStorage = storage;
            }
          }
          if (groupStorage == null) return null;
          if (agreed != null && !agreed.equals(groupStorage)) return null;
          agreed = groupStorage;
        }
        if (word.equals(agreed)) return lockedWordResult();
        if (floating.equals(agreed)) {
          return new ParameterImpl(Parameter.RETURN_NAME, DoubleDataType.dataType, floating, program);
        }
        return null;
      } finally {
        inheritedActive.remove(entry);
      }
    }

    private Parameter peerDispatchResult(Function peer)
        throws CancelledException, InvalidInputException {
      var ret = result(peer);
      if (ret != null) {
        var storage = ret.getVariableStorage();
        if (word.equals(storage) || floating.equals(storage) || storage.isVoidStorage()) return ret;
      }
      // A sibling method that allocates an object and initializes fields via x0/RAX
      // loses x0 in a raw single-function decompile because x0 is read locally.
      // Only forwardedResult (never copiesNull) is queried, so void siblings stay void.
      if (eligible(peer)) {
        return forwardedResult(peer);
      }
      return null;
    }

    private boolean hasDirectCaller(Function function) {
      for (var ref : program.getReferenceManager().getReferencesTo(function.getEntryPoint())) {
        if (!ref.getReferenceType().isCall()) continue;
        var site = program.getListing().getInstructionAt(ref.getFromAddress());
        if (site != null && site.getFlowType().isCall() && !site.getFlowType().isComputed()) return true;
      }
      return false;
    }

    private boolean callerReadsStorage(Function callee, VariableStorage storage, int depth,
        HashSet<Address> seen) throws CancelledException {
      if (depth <= 0 || !seen.add(callee.getEntryPoint())) return false;
      var reg = storage.getRegister();
      var node = storage.getFirstVarnode();
      if (reg == null || node == null) return false;
      var regBase = reg.getBaseRegister();
      for (var ref : program.getReferenceManager().getReferencesTo(callee.getEntryPoint())) {
        monitor.checkCancelled();
        if (!ref.getReferenceType().isCall()) continue;
        var site = program.getListing().getInstructionAt(ref.getFromAddress());
        if (site == null || site.getFlowType().isComputed() || site.getFallThrough() == null) continue;
        var owner = program.getFunctionManager().getFunctionContaining(site.getAddress());
        if (owner == null) continue;
        if (readsStorageAfterCall(owner, site.getFallThrough(), storage, regBase, node, depth, seen)) {
          return true;
        }
      }
      return false;
    }

    // An async/async*/sync* function that calls a structurally proved
    // InitSuspendableFunctionStub always yields a boxed Future/Stream/Iterable
    // in x0/RAX on its first suspend, even if its body is an infinite loop
    // with no reachable ReturnAsync epilogue.
    Parameter suspendableWordResult(Function function)
        throws CancelledException, InvalidInputException {
      if (function.isThunk() || function.isExternal() || function.hasNoReturn()) return null;
      var cc = function.getCallingConventionName();
      if (cc != null && !"__dart".equals(cc)) return null;
      for (var callee : function.getCalledFunctions(monitor)) {
        if (!callee.isExternal() && DartThreadCalls.isSuspendInit(program, callee)) {
          return lockedWordResult();
        }
      }
      return null;
    }

    // Recover a managed word (x0/RAX) or unboxed double (d0/XMM0) return when
    // Ghidra's single-function recovery leaves storage unassigned or void
    // (e.g. x0 read locally in a late-init sentinel check, or d0 materialized
    // via vector ops without callers in scope). Require BOTH callee-side
    // all-paths definition of the return register at every reachable normal
    // RETURN and independent caller/interface evidence:
    //  1. Direct caller-side consumption of that return register (word or double), OR
    //  2. When no direct callers exist: L2 non-void return proof (word) or
    //     unanimous GDT dispatch peer contract (word or double).
    Parameter provedRegisterReturn(Function function) throws CancelledException, InvalidInputException {
      if (function.isThunk() || function.isExternal() || function.hasNoReturn()) return null;
      var cc = function.getCallingConventionName();
      if (cc != null && !"__dart".equals(cc)) return null;
      var wordReg = word.getRegister();
      var floatReg = floating.isRegisterStorage() ? floating.getRegister() : null;
      if (wordReg != null && callerReadsStorage(function, word, 3, new HashSet<>())
          && mustDefineAtAllReturns(function, wordReg.getBaseRegister())) {
        return lockedWordResult();
      }
      if (floatReg != null && callerReadsStorage(function, floating, 3, new HashSet<>())
          && mustDefineAtAllReturns(function, floatReg.getBaseRegister())) {
        return new ParameterImpl(Parameter.RETURN_NAME, DoubleDataType.dataType, floating, program);
      }
      if (facts == null || hasDirectCaller(function)) return null;
      if (wordReg != null && facts.isNonVoidWordCode(function.getEntryPoint())
          && mustDefineAtAllReturns(function, wordReg.getBaseRegister())) {
        return lockedWordResult();
      }
      var peer = inheritedDispatchResult(function);
      if (peer == null) return null;
      var peerStorage = peer.getVariableStorage();
      if (wordReg != null && word.equals(peerStorage)
          && mustDefineAtAllReturns(function, wordReg.getBaseRegister())) {
        return lockedWordResult();
      }
      if (floatReg != null && floating.equals(peerStorage)
          && mustDefineAtAllReturns(function, floatReg.getBaseRegister())) {
        return new ParameterImpl(Parameter.RETURN_NAME, DoubleDataType.dataType, floating, program);
      }
      return null;
    }

    private boolean mustDefineAtAllReturns(Function function,
        ghidra.program.model.lang.Register targetBase) throws CancelledException {
      var pending = new ArrayDeque<Address>();
      var visited = new HashSet<Address>();
      var funcBody = body(function);
      pending.add(function.getEntryPoint());
      int returns = 0;
      while (!pending.isEmpty()) {
        monitor.checkCancelled();
        Address addr = pending.removeFirst();
        if (!visited.add(addr)) continue;
        if (!funcBody.contains(addr)) return false;
        var ins = program.getListing().getInstructionAt(addr);
        if (ins == null) return false;
        boolean isRet = false;
        for (var op : ins.getPcode()) {
          if (op.getOpcode() == PcodeOp.RETURN) {
            isRet = true;
            break;
          }
        }
        if (isRet) {
          if (DartRegisterLiveness.mustDefine(program, function, ins, targetBase)
              != DartRegisterLiveness.State.DEFINED) return false;
          returns++;
          continue;
        }
        var flow = ins.getFlowType();
        if (flow.isJump()) {
          var targets = ins.getFlows();
          if (targets.length == 0) return false;
          for (var t : targets) pending.add(t);
        } else if (flow.isTerminal()) {
          if (flow.isCall() && noReturn(function, ins)) continue;
          return false;
        }
        if (ins.getFallThrough() != null) pending.add(ins.getFallThrough());
      }
      return returns > 0;
    }

    private boolean readsStorageAfterCall(Function owner, Address start, VariableStorage storage,
        ghidra.program.model.lang.Register regBase, Varnode node, int depth,
        HashSet<Address> seen) throws CancelledException {
      var visited = new HashSet<Address>();
      Address cursor = start;
      for (int step = 0; step < 16 && cursor != null && visited.add(cursor); step++) {
        monitor.checkCancelled();
        if (!owner.getBody().contains(cursor)) return false;
        var ins = program.getListing().getInstructionAt(cursor);
        if (ins == null) return false;
        if (DartRegisterLiveness.isZeroingIdiom(ins, regBase)) return false;
        boolean returns = false;
        boolean kills = false;
        for (var op : ins.getPcode()) {
          if (op.getOpcode() == PcodeOp.RETURN) {
            returns = true;
            continue;
          }
          for (var input : op.getInputs()) {
            if (input.isRegister() && input.intersects(node)) return true;
          }
          var out = op.getOutput();
          if (out != null && out.isRegister() && out.intersects(node)) {
            kills = true;
            break;
          }
        }
        if (kills) return false;
        if (returns) {
          if (word.equals(storage) && facts != null && facts.isNonVoidWordCode(owner.getEntryPoint())) {
            return true;
          }
          return callerReadsStorage(owner, storage, depth - 1, seen);
        }
        var flow = ins.getFlowType();
        if (flow.isCall()) return false;
        if (flow.isFallthrough()) {
          cursor = ins.getFallThrough();
        } else if (flow.isJump() && !flow.isConditional() && ins.getFlows().length == 1) {
          cursor = ins.getFlows()[0];
        } else {
          return false;
        }
      }
      return false;
    }

    boolean noReturn(Function caller, Instruction call) {
      var signature = override(caller, call);
      if (signature != null) return signature.hasNoReturn();
      var flows = call.getFlows();
      var target = flows.length == 1 ? program.getFunctionManager().getFunctionAt(flows[0]) : null;
      return target != null && target.hasNoReturn();
    }

    AddressSetView body(Function function) throws CancelledException {
      Address entry = function.getEntryPoint();
      AddressSetView body = bodies.get(entry);
      if (body == null) {
        body = CreateFunctionCmd.getFunctionBody(program, entry, false, monitor);
        monitor.checkCancelled();
        bodies.put(entry, body);
      }
      return body;
    }

    /** Let native SSA prove call results forwarded through spills and merges.
     * The candidate return is temporary: a live x0 alone is not evidence. Every
     * native RETURN must trace to a known x0 call result or its caller-local
     * spill. This establishes the result bank/width, not unchanged pointer bits
     * or a Class across arbitrary calls. Restored inputs and raw loads reject.
     */
    Parameter forwardedResult(Function function) throws CancelledException, InvalidInputException {
      var storage = word;
      boolean known = false;
      for (var callee : function.getCalledFunctions(monitor)) {
        known |= !callee.isExternal() && !callee.hasNoReturn()
            && callee.getReturn().getVariableStorage().equals(storage);
      }
      // A shared completion tail may contain only an indirect call. Its
      // caller-local override is independent evidence too; requiring a direct
      // callee here would discard the very result that the SSA probe can prove.
      var overrides = ghidra.program.model.pcode.HighFunction.findOverrideSpace(function);
      if (!known && overrides != null) {
        for (var symbol : program.getSymbolTable().getSymbols(overrides)) {
          var signature = resultOverride(function, symbol.getAddress());
          if (signature == null || signature.hasNoReturn() || signature.getReturnType().getLength() != 8) continue;
          var model = program.getCompilerSpec().getCallingConvention(signature.getCallingConventionName());
          known |= model != null && model.getStorageLocations(program,
              new ghidra.program.model.data.DataType[] {signature.getReturnType()}, true, false)[0].equals(storage);
        }
      }
      if (!known || function.isThunk()) return null;
      var type = function.getReturnType();
      var oldStorage = function.getReturn().getVariableStorage();
      var source = function.getReturn().getSource();
      var signatureSource = function.getSignatureSource();
      try {
        // A concrete word locks the probe output; undefined8 is deliberately
        // unlocked by the native engine and can disappear before SSA exists.
        function.setReturn(ghidra.program.model.data.UnsignedLongLongDataType.dataType,
            storage, SourceType.ANALYSIS);
        if (!opened) opened = decompiler.openProgram(program);
        if (!opened) return null;
        decompiler.flushCache();
        var probe = decompiler.decompileFunction(function, timeoutSeconds, monitor);
        monitor.checkCancelled();
        if (!probe.decompileCompleted() || probe.getHighFunction() == null) return null;
        int returns = 0;
        var high = probe.getHighFunction();
        for (var it = high.getPcodeOps(); it.hasNext();) {
          var op = it.next();
          if (op.getOpcode() != PcodeOp.RETURN) continue;
          // Ghidra emits an artificial RETURN after a non-returning call.
          if (op.getNumInputs() == 1) {
            var end = program.getListing().getInstructionAt(op.getSeqnum().getTarget());
            if (end != null && end.getFlowType().isCall() && noReturn(function, end)) continue;
          }
          returns++;
          if (op.getNumInputs() != 2 || !forwarded(op.getInput(1), high,
              java.util.Collections.newSetFromMap(new java.util.IdentityHashMap<>()),
              new int[] {4096})) return null;
        }
        // Keep the proved physical word locked in subsequent native passes.
        // undefined8 is an unlocked type: F5 can drop its unused call result
        // again even after this successful probe. This asserts bits, not Future
        // or the source-level value with which that Future is completed.
        return returns == 0 ? null : new ParameterImpl(Parameter.RETURN_NAME,
            ghidra.program.model.data.UnsignedLongLongDataType.dataType, storage, program);
      } finally {
        function.setReturn(type, oldStorage, source);
        function.setSignatureSource(signatureSource);
        decompiler.flushCache();
      }
    }

    private boolean forwarded(Varnode value, ghidra.program.model.pcode.HighFunction high,
        java.util.Set<Varnode> path, int[] budget)
        throws CancelledException, InvalidInputException {
      monitor.checkCancelled();
      if (value == null || value.getSize() != 8 || --budget[0] < 0 || !path.add(value)) return false;
      try {
        var op = value.getDef();
        if (op == null) return false;
        if (op.getOpcode() == PcodeOp.COPY || op.getOpcode() == PcodeOp.CAST) {
          return forwarded(op.getInput(0), high, path, budget);
        }
        if (op.getOpcode() == PcodeOp.MULTIEQUAL) {
          for (var input : op.getInputs()) if (!forwarded(input, high, path, budget)) return false;
          return op.getNumInputs() != 0;
        }
        if (op.getOpcode() == PcodeOp.INDIRECT && value.getAddress().isStackAddress()
            && value.getOffset() < 0 && (value.getOffset() & 7) == 0 && op.getInput(1).isConstant()) {
          var effect = high.getOpRef((int) op.getInput(1).getOffset());
          // A call may change a spilled reference (including GC relocation).
          // Its eight-byte result slot is still explicitly reloaded into x0.
          // Follow its initialization only for ABI width; object provenance
          // deliberately retains the stricter helper-only rule elsewhere.
          if (effect != null && (effect.getOpcode() == PcodeOp.CALL
              || effect.getOpcode() == PcodeOp.CALLIND)) {
            return forwarded(op.getInput(0), high, path, budget);
          }
        }
        if (op.getOpcode() != PcodeOp.CALL && op.getOpcode() != PcodeOp.CALLIND) return false;
        var caller = high.getFunction();
        var instruction = program.getListing().getInstructionAt(op.getSeqnum().getTarget());
        if (instruction == null) return false;
        var override = override(caller, instruction);
        if (override != null) {
          var model = program.getCompilerSpec().getCallingConvention(override.getCallingConventionName());
          return model != null && !override.hasNoReturn() && override.getReturnType().getLength() == 8
              && model.getStorageLocations(program,
                  new ghidra.program.model.data.DataType[] {override.getReturnType()}, true, false)[0]
                  .equals(word);
        }
        if (op.getOpcode() != PcodeOp.CALL) return false;
        var callee = program.getFunctionManager().getFunctionAt(op.getInput(0).getAddress());
        if (callee == null || callee.isExternal() || callee.hasNoReturn()
            || callee.getEntryPoint().equals(caller.getEntryPoint())) return false;
        // Consult independently saved storage only. Decompiling an unresolved
        // recursive callee here could learn from our temporary candidate and
        // turn the probe into its own evidence.
        var returned = callee.getReturn();
        return returned.getDataType().getLength() == 8
            && returned.getVariableStorage().equals(word);
      } finally {
        path.remove(value);
      }
    }

    Parameter result(Function function) throws CancelledException, InvalidInputException {
      if (DartFunctionAnalyzer.incomplete(function) && function.getSignatureSource()
          .isLowerOrEqualPriorityThan(SourceType.ANALYSIS)) {
        return null;
      }
      Parameter declared = function.getReturn();
      if (function.getSignatureSource() != SourceType.DEFAULT
          || !declared.getVariableStorage().isUnassignedStorage()) {
        return declared;
      }
      Address entry = function.getEntryPoint();
      if (inferred.containsKey(entry)) {
        return inferred.get(entry);
      }
      inferred.put(entry, null);
      if (!opened) {
        var options = new DecompileOptions();
        options.grabFromProgram(program);
        decompiler.setOptions(options);
        opened = decompiler.openProgram(program);
        if (!opened) {
          return null;
        }
      }
      var result = decompiler.decompileFunction(function, timeoutSeconds, monitor);
      monitor.checkCancelled();
      if (!result.decompileCompleted() || result.getHighFunction() == null) {
        return null;
      }
      var prototype = result.getHighFunction().getFunctionPrototype();
      var storage = prototype.getReturnStorage();
      // Saved registers in shared stubs can look like an input/output pair.
      // Only supplement a single managed result, never a pass-through input.
      if (!storage.isRegisterStorage()) {
        return null;
      }
      for (int i = 0; i < prototype.getNumParams(); i++) {
        if (storage.intersects(prototype.getParam(i).getStorage())) {
          return null;
        }
      }
      Parameter recovered = new ParameterImpl(Parameter.RETURN_NAME,
          prototype.getReturnType(), storage, program);
      inferred.put(entry, recovered);
      return recovered;
    }

    @Override
    public void close() {
      decompiler.dispose();
    }
  }
}
