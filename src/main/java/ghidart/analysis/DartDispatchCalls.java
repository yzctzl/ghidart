package ghidart.analysis;

import ghidart.target.DartTarget;
import ghidra.app.cmd.function.DecompilerParameterIdCmd;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DoubleDataType;
import ghidra.program.model.data.FunctionDefinitionDataType;
import ghidra.program.model.data.ParameterDefinition;
import ghidra.program.model.data.ParameterDefinitionImpl;
import ghidra.program.model.data.Undefined;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.VariableStorage;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;
import ghidra.util.exception.InvalidInputException;
import ghidra.util.task.TaskMonitor;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** One selected caller shares the same bounded set of bodies for argument and result recovery. */
final class DartDispatchCalls {
  private final Program program;
  private final Function caller;
  private final DecompInterface decompiler;
  private final int timeout;
  private final TaskMonitor monitor;
  private final long deadline = System.nanoTime() + 30_000_000_000L;
  private final Map<Address, HighFunction> bodies = new HashMap<>();
  private final Map<Address, Set<Address>> installed = new HashMap<>();
  private final Set<Address> unresolvedSites = new HashSet<>();
  private DartArgumentCalls dispatchMatcher;

  DartDispatchCalls(Function caller, DecompInterface decompiler, int timeout, TaskMonitor monitor) {
    this.program = caller.getProgram();
    this.caller = caller;
    this.decompiler = decompiler;
    this.timeout = timeout;
    this.monitor = monitor;
  }

  HighFunction decompile(Address entry) throws CancelledException {
    if (bodies.containsKey(entry)) return bodies.get(entry);
    long seconds = (deadline - System.nanoTime()) / 1_000_000_000L;
    if (seconds <= 0 || bodies.size() >= DartSsaValues.ALTERNATIVES) return null;
    var target = program.getFunctionManager().getFunctionAt(entry);
    if (target == null || target.isExternal() || target.isThunk() || target.hasNoReturn()
        || target.equals(caller) || DartFunctionAnalyzer.incomplete(target)) return null;
    var result = decompiler.decompileFunction(target, (int) Math.min(timeout, seconds), monitor);
    monitor.checkCancelled();
    var body = result.decompileCompleted() ? result.getHighFunction() : null;
    bodies.put(entry, body);
    return body;
  }

  boolean accepts(Address site) {
    var instruction = program.getListing().getInstructionAt(site);
    return instruction != null && caller.getBody().contains(site)
        && instruction.getFlowType().isComputed() && instruction.getFlowType().isCall()
        && (installed.containsKey(site) || !DartThreadCalls.blocksResult(program, caller, site));
  }

  boolean stable(Map<Address, Set<Address>> targets) {
    return targets.entrySet().containsAll(installed.entrySet());
  }

  boolean recover(HighFunction high, DartSsaValues values, Map<Address, Set<Address>> targets,
      DartObjectIndex index, MessageLog log) throws CancelledException {
    if (!DartAbiAnalyzer.automatic(caller)) return false;
    for (var it = high.getPcodeOps(); it.hasNext();) {
      var op = it.next();
      var site = op.getSeqnum().getTarget();
      if (op.getOpcode() != PcodeOp.CALLIND) continue;
      var existing = DartRuntimeCalls.callSignature(program, caller, site);
      boolean heuristic = existing != null
          && DartThreadCalls.isHeuristicDispatch(program, caller, site);
      if (existing != null && !heuristic) continue;
      var entries = targets.get(site);
      try {
        if (entries != null && values.dispatchLoad(op.getInput(0))) {
          var signature = commonSignature(site, entries, index);
          if (signature != null) {
            if (!heuristic || !sameSignature(existing, signature)) {
              DartThreadCalls.installConcreteDispatch(program, caller, site, signature);
              installed.put(site, entries);
            }
            continue;
          }
        }
        if (existing != null) continue;
        var call = program.getListing().getInstructionAt(site);
        if (dispatchMatcher == null) dispatchMatcher = new DartArgumentCalls(program);
        var fallback = dispatchMatcher.registerDispatchSignature(caller, call, op);
        if (fallback != null) {
          DartThreadCalls.installHeuristicDispatch(program, caller, site, fallback);
          unresolvedSites.add(site);
        }
      } catch (InvalidInputException e) {
        log.appendMsg("Dart ABI", "Dispatch at " + site + ": " + e.getMessage());
      }
    }
    return !installed.isEmpty() || !unresolvedSites.isEmpty();
  }

  private static boolean sameSignature(ghidra.program.model.listing.FunctionSignature a,
      FunctionDefinitionDataType b) {
    if (!a.getCallingConventionName().equals(b.getCallingConventionName())) return false;
    if (!a.getReturnType().isEquivalent(b.getReturnType())) return false;
    var pa = a.getArguments();
    var pb = b.getArguments();
    if (pa.length != pb.length) return false;
    for (int i = 0; i < pa.length; i++) {
      if (!pa[i].getDataType().isEquivalent(pb[i].getDataType())) return false;
    }
    return true;
  }

  // A register may pass through the caller without a local definition.
  // Reopen parameter recovery once for resolved sites; unresolved receiver
  // overrides only need a fresh decompile and must not disturb caller contracts.
  HighFunction reanalyze() throws CancelledException {
    if (!installed.isEmpty()) {
      var savedReturn = caller.getReturn();
      var savedReturnType = savedReturn.getDataType();
      var savedStorage = savedReturn.getVariableStorage();
      boolean hadReturn = savedStorage.isRegisterStorage() || savedStorage.isCompoundStorage();
      caller.setSignatureSource(SourceType.DEFAULT);
      var cmd = new DecompilerParameterIdCmd("Dart dispatch", new AddressSet(caller.getEntryPoint()),
          SourceType.DEFAULT, true, false, timeout);
      if (!cmd.applyTo(program, monitor)) return null;
      // Preserve a managed return contract recovered by DartAbiAnalyzer if
      // DecompilerParameterIdCmd drops it back to unassigned/void.
      var afterStorage = caller.getReturn().getVariableStorage();
      if (hadReturn && (afterStorage.isUnassignedStorage() || afterStorage.isVoidStorage())) {
        try {
          caller.setReturn(savedReturnType, savedStorage, SourceType.ANALYSIS);
        } catch (InvalidInputException e) {
          // Keep Parameter ID return if restoration is rejected.
        }
      }
      // The caller was entirely automatic before Parameter ID. When a new
      // argument precedes an existing one, HighFunctionDBUtil can create a
      // unique non-default name via ParameterImpl with source USER_DEFINED.
      // Only names produced by this command may be reclassified.
      for (var parameter : caller.getParameters()) {
        if (parameter.getSource() == SourceType.USER_DEFINED)
          parameter.getSymbol().setSource(SourceType.ANALYSIS);
      }
    }
    decompiler.flushCache();
    var revised = decompiler.decompileFunction(caller, timeout, monitor);
    monitor.checkCancelled();
    return revised.decompileCompleted() ? revised.getHighFunction() : null;
  }

  private record Input(VariableStorage storage, boolean floating) {
    DataType type() {
      return floating ? DoubleDataType.dataType : Undefined.getUndefinedDataType(storage.size());
    }
  }

  // An implementation may never read 'this'. Restore that one implicit
  // position only, including a receiver-only call with no other live inputs.
  // All other inputs must be live in every implementation and match the
  // compiler model without holes or hidden registers.
  private FunctionDefinitionDataType commonSignature(Address site, Set<Address> entries,
      DartObjectIndex index) throws CancelledException, InvalidInputException {
    var spec = program.getCompilerSpec();
    var model = spec.getDefaultCallingConvention();
    var pair = spec.getCallingConvention("__dart_pair");
    var result = Undefined.getUndefinedDataType(16);
    var joined = pair == null ? VariableStorage.UNASSIGNED_STORAGE
        : pair.getStorageLocations(program, new DataType[] {result}, true, false)[0];
    var call = program.getListing().getInstructionAt(site);
    boolean both = joined.isCompoundStorage() && DartAbiAnalyzer.pairUseAt(caller, call,
        joined.getVarnodes()) == DartAbiAnalyzer.PairUse.BOTH;
    if (both) model = pair;
    var word = DartTarget.wordResult(program);
    var fp = DartTarget.resultStorage(program, DoubleDataType.dataType);
    VariableStorage output = null;
    var abi = DartTarget.of(program).abi();
    var receiver = program.getRegister(abi.receiver());
    List<Input> common = null;
    for (var entry : entries) {
      if (!index.instanceMethod(entry)) return null;
      var body = decompile(entry);
      if (body == null || !DartAbiAnalyzer.automatic(body.getFunction())) return null;
      var prototype = body.getFunctionPrototype();
      var storageOut = prototype.getReturnStorage();
      if (both) {
        // Native Parameter ID can lose a forwarded half or infer void.
        // Keep this correction local to the consumer of both registers.
        if (!word.equals(storageOut) && !joined.equals(storageOut) && !storageOut.isVoidStorage())
          return null;
        output = joined;
      } else {
        if (!word.equals(storageOut) && !(fp.equals(storageOut)
            && prototype.getReturnType() instanceof DoubleDataType)) return null;
        if (output != null && !output.equals(storageOut)) return null;
        output = storageOut;
      }
      var inputs = explicitInputs(prototype, abi, receiver);
      if (inputs == null) return null;
      // A method can ignore an explicit argument. Never reduce a known
      // wider signature to just "this" because its body has no live inputs.
      var declared = index.receiver(entry);
      if (inputs.isEmpty() && declared != null
          && (declared.stackOnly() || declared.optional() != 0
              || declared.parameters() != null && declared.parameters() != 1)) return null;
      if (common == null) common = inputs;
      else if (!common.equals(inputs)) return null;
    }
    if (common == null) return null;
    var types = new DataType[common.size() + 2];
    types[1] = Undefined.getUndefinedDataType(8);
    types[0] = both ? result : fp.equals(output) ? DoubleDataType.dataType : types[1];
    for (int i = 0; i < common.size(); i++) {
      types[i + 2] = common.get(i).type();
    }
    var storage = model.getStorageLocations(program, types, true, false);
    if (!storage[0].equals(output)) return null;
    var receiverStorage = storage[1];
    if (!receiverStorage.isRegisterStorage() || receiverStorage.size() != 8
        || !receiverStorage.getFirstVarnode().getAddress().equals(receiver.getAddress())) return null;
    var args = new ParameterDefinition[types.length - 1];
    args[0] = new ParameterDefinitionImpl("receiver", types[1], null);
    for (int i = 0; i < common.size(); i++) {
      if (!common.get(i).storage().equals(storage[i + 2])) return null;
      args[i + 1] = new ParameterDefinitionImpl("arg" + (i + 1), types[i + 2], null);
    }
    var signature = new FunctionDefinitionDataType("dispatch", program.getDataTypeManager());
    signature.setCallingConvention(model.getName());
    signature.setReturnType(types[0]);
    signature.setArguments(args);
    return signature;
  }

  // CPU and floating-point parameters use independent banks. Keep native
  // order and verify every storage location against the compiler spec.
  private List<Input> explicitInputs(ghidra.program.model.pcode.FunctionPrototype prototype,
      DartTarget.ManagedAbi abi, ghidra.program.model.lang.Register receiver) {
    var inputs = new ArrayList<Input>();
    for (int i = 0; i < prototype.getNumParams(); i++) {
      var storage = prototype.getParam(i).getStorage();
      if (!storage.isRegisterStorage() || storage.size() > 8) return null;
      var register = program.getRegister(storage.getFirstVarnode().getAddress(), 8);
      if (register == null || !abi.positional().contains(register.getName())) return null;
      if (register.equals(receiver) && storage.size() == 8) continue;
      inputs.add(new Input(storage, prototype.getParam(i).getDataType() instanceof DoubleDataType));
    }
    return inputs;
  }
}
