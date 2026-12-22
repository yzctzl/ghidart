package ghidart.analysis;

import ghidart.target.DartTarget;
import ghidra.app.cmd.function.DecompilerParameterIdCmd;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.FunctionDefinitionDataType;
import ghidra.program.model.data.ParameterDefinition;
import ghidra.program.model.data.ParameterDefinitionImpl;
import ghidra.program.model.data.Undefined;
import ghidra.program.model.listing.Function;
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
    if (targets.isEmpty() || !DartAbiAnalyzer.automatic(caller)) return false;
    for (var it = high.getPcodeOps(); it.hasNext();) {
      var op = it.next();
      var site = op.getSeqnum().getTarget();
      var entries = targets.get(site);
      if (entries == null || op.getOpcode() != PcodeOp.CALLIND || op.getNumInputs() != 1
          || !values.dispatchLoad(op.getInput(0)) || DartRuntimeCalls.hasOverride(program, caller, site)) continue;
      var args = commonInputs(entries, index);
      if (args == null) continue;
      try {
        var signature = new FunctionDefinitionDataType("dispatch", program.getDataTypeManager());
        signature.setCallingConvention(program.getCompilerSpec().getDefaultCallingConvention().getName());
        signature.setReturnType(Undefined.getUndefinedDataType(8));
        signature.setArguments(args);
        DartThreadCalls.install(program, caller, site, signature);
        installed.put(site, entries);
      } catch (InvalidInputException e) {
        log.appendMsg("Dart ABI", "Dispatch at " + site + ": " + e.getMessage());
      }
    }
    return !installed.isEmpty();
  }

  // A register may pass through the caller without a local definition.
  // Reopen parameter recovery once for all newly typed sites.
  HighFunction reanalyze() throws CancelledException {
    caller.setSignatureSource(SourceType.DEFAULT);
    var cmd = new DecompilerParameterIdCmd("Dart dispatch", new AddressSet(caller.getEntryPoint()),
        SourceType.DEFAULT, true, false, timeout);
    if (!cmd.applyTo(program, monitor)) return null;
    decompiler.flushCache();
    var revised = decompiler.decompileFunction(caller, timeout, monitor);
    monitor.checkCancelled();
    return revised.decompileCompleted() ? revised.getHighFunction() : null;
  }

  // An implementation may never read 'this'. Restore that one implicit
  // position only, including a receiver-only call with no other live inputs.
  // All other inputs must be live in every implementation and match the
  // compiler model without holes or hidden registers.
  private ParameterDefinition[] commonInputs(Set<Address> entries, DartObjectIndex index)
      throws CancelledException {
    var abi = DartTarget.of(program).abi();
    var receiver = program.getRegister(abi.receiver());
    List<VariableStorage> common = null;
    for (var entry : entries) {
      if (!index.instanceMethod(entry)) return null;
      var body = decompile(entry);
      if (body == null || !DartAbiAnalyzer.automatic(body.getFunction())) return null;
      var prototype = body.getFunctionPrototype();
      if (!DartTarget.wordResult(program).equals(prototype.getReturnStorage())) return null;
      var inputs = new ArrayList<VariableStorage>();
      for (int i = 0; i < prototype.getNumParams(); i++) {
        var storage = prototype.getParam(i).getStorage();
        if (!storage.isRegisterStorage() || storage.size() > 8) return null;
        var register = program.getRegister(storage.getFirstVarnode().getAddress(), 8);
        if (register == null || !abi.positional().contains(register.getName())) return null;
        if (register.equals(receiver) && storage.size() == 8) continue;
        inputs.add(storage);
      }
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
    types[0] = types[1] = Undefined.getUndefinedDataType(8);
    for (int i = 0; i < common.size(); i++) {
      types[i + 2] = Undefined.getUndefinedDataType(common.get(i).size());
    }
    var model = program.getCompilerSpec().getDefaultCallingConvention();
    var storage = model.getStorageLocations(program, types, true, false);
    var receiverStorage = storage[1];
    if (!receiverStorage.isRegisterStorage() || receiverStorage.size() != 8
        || !receiverStorage.getFirstVarnode().getAddress().equals(receiver.getAddress())) return null;
    var args = new ParameterDefinition[types.length - 1];
    args[0] = new ParameterDefinitionImpl("receiver", types[1], null);
    for (int i = 0; i < common.size(); i++) {
      if (!common.get(i).equals(storage[i + 2])) return null;
      args[i + 1] = new ParameterDefinitionImpl("arg" + (i + 1), types[i + 2], null);
    }
    return args;
  }
}
