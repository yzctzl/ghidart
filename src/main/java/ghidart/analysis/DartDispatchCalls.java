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
      if (op.getOpcode() != PcodeOp.CALLIND
          || DartRuntimeCalls.hasOverride(program, caller, site)) continue;
      var entries = targets.get(site);
      try {
        if (entries != null && values.dispatchLoad(op.getInput(0))) {
          var signature = commonSignature(site, entries, index);
          if (signature != null) {
            DartThreadCalls.install(program, caller, site, signature);
            installed.put(site, entries);
            continue;
          }
        }
        var fallback = unresolvedRegisterSignature(site, op);
        if (fallback != null) {
          DartThreadCalls.install(program, caller, site, fallback);
          unresolvedSites.add(site);
        }
      } catch (InvalidInputException e) {
        log.appendMsg("Dart ABI", "Dispatch at " + site + ": " + e.getMessage());
      }
    }
    return !installed.isEmpty() || !unresolvedSites.isEmpty();
  }

  // A register may pass through the caller without a local definition.
  // Reopen parameter recovery once for resolved sites; unresolved receiver
  // overrides only need a fresh decompile and must not disturb caller contracts.
  HighFunction reanalyze() throws CancelledException {
    if (!installed.isEmpty()) {
      caller.setSignatureSource(SourceType.DEFAULT);
      var cmd = new DecompilerParameterIdCmd("Dart dispatch", new AddressSet(caller.getEntryPoint()),
          SourceType.DEFAULT, true, false, timeout);
      if (!cmd.applyTo(program, monitor)) return null;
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

  private enum RegState { DEFINED, ABSENT, UNKNOWN }

  // When a polymorphic GDT dispatch cannot be narrowed to a finite target set,
  // Ghidra's untyped CALLIND heuristic drops x1/RDI whenever [recv - 1] read
  // the receiver directly, and can pick up dead registers after ABI holes.
  // Recover the proved receiver plus contiguous, all-paths prepared CPU/FP args.
  private FunctionDefinitionDataType unresolvedRegisterSignature(Address site, PcodeOp op)
      throws InvalidInputException {
    var call = program.getListing().getInstructionAt(site);
    if (call == null) return null;
    if (dispatchMatcher == null) dispatchMatcher = new DartArgumentCalls(program);
    if (!dispatchMatcher.proveRegisterDispatch(caller, call)) return null;

    var abi = DartTarget.of(program).abi();
    var argTypes = new ArrayList<DataType>();
    var argNames = new ArrayList<String>();
    argTypes.add(Undefined.getUndefinedDataType(8));
    argNames.add("receiver");

    int cpuCount = 0;
    for (int i = 1; i < abi.cpuPositional().size(); i++) {
      var reg = program.getRegister(abi.cpuPositional().get(i));
      if (reg == null) return null;
      var state = preparedArg(call, reg.getBaseRegister());
      if (state == RegState.UNKNOWN) return null;
      if (state == RegState.ABSENT) break;
      cpuCount++;
      argTypes.add(Undefined.getUndefinedDataType(8));
      argNames.add("arg" + cpuCount);
    }
    int fpCount = 0;
    for (var name : abi.fpPositional()) {
      var reg = program.getRegister(name);
      if (reg == null) return null;
      var state = preparedArg(call, reg.getBaseRegister());
      if (state == RegState.UNKNOWN) return null;
      if (state == RegState.ABSENT) break;
      fpCount++;
      argTypes.add(DoubleDataType.dataType);
      argNames.add("fpArg" + fpCount);
    }

    var spec = program.getCompilerSpec();
    var model = spec.getDefaultCallingConvention();
    var pair = spec.getCallingConvention("__dart_pair");
    var pairType = Undefined.getUndefinedDataType(16);
    var joined = pair == null ? VariableStorage.UNASSIGNED_STORAGE
        : pair.getStorageLocations(program, new DataType[] {pairType}, true, false)[0];
    boolean both = joined.isCompoundStorage()
        && DartAbiAnalyzer.pairUseAt(caller, call, joined.getVarnodes()) == DartAbiAnalyzer.PairUse.BOTH;
    DataType returnType;
    if (both) {
      model = pair;
      returnType = pairType;
    } else if (consumesFloatResult(call, op)) {
      returnType = DoubleDataType.dataType;
    } else {
      returnType = Undefined.getUndefinedDataType(8);
    }

    var types = new DataType[argTypes.size() + 1];
    types[0] = returnType;
    for (int i = 0; i < argTypes.size(); i++) types[i + 1] = argTypes.get(i);
    var storage = model.getStorageLocations(program, types, true, false);
    var receiverReg = program.getRegister(abi.receiver());
    if (!storage[1].isRegisterStorage() || storage[1].size() != 8
        || !storage[1].getFirstVarnode().getAddress().equals(receiverReg.getAddress())) return null;
    for (int i = 0; i < cpuCount; i++) {
      var expected = program.getRegister(abi.cpuPositional().get(i + 1));
      var loc = storage[i + 2];
      if (!loc.isRegisterStorage() || loc.size() != 8
          || !loc.getFirstVarnode().getAddress().equals(expected.getAddress())) return null;
    }
    for (int i = 0; i < fpCount; i++) {
      var expected = program.getRegister(abi.fpPositional().get(i));
      var loc = storage[cpuCount + 2 + i];
      if (!loc.isRegisterStorage() || loc.size() != 8
          || !loc.getFirstVarnode().getAddress().equals(expected.getAddress())) return null;
    }

    var args = new ParameterDefinition[argTypes.size()];
    for (int i = 0; i < args.length; i++) {
      args[i] = new ParameterDefinitionImpl(argNames.get(i), argTypes.get(i), null);
    }
    var signature = new FunctionDefinitionDataType("dispatch", program.getDataTypeManager());
    signature.setCallingConvention(model.getName());
    signature.setReturnType(returnType);
    signature.setArguments(args);
    return signature;
  }

  private boolean consumesFloatResult(Instruction call, PcodeOp op) {
    var fpStorage = DartTarget.resultStorage(program, DoubleDataType.dataType);
    var wordStorage = DartTarget.wordResult(program);
    if (!fpStorage.isRegisterStorage() || !wordStorage.isRegisterStorage()) return false;
    var fpReg = program.getRegister(fpStorage.getFirstVarnode().getAddress(), 8);
    var wordReg = program.getRegister(wordStorage.getFirstVarnode().getAddress(), 8);
    if (fpReg == null || wordReg == null) return false;
    var fpBase = fpReg.getBaseRegister();
    var wordBase = wordReg.getBaseRegister();
    if (op.getOutput() != null) {
      var outReg = program.getRegister(op.getOutput().getAddress(), op.getOutput().getSize());
      if (outReg != null && outReg.getBaseRegister().equals(fpBase)) return true;
    }
    boolean fpLive = true;
    boolean wordLive = true;
    var cur = call.getNext();
    for (int i = 0; i < 16 && cur != null && caller.getBody().contains(cur.getAddress()); i++) {
      if (cur.getFlowType().isTerminal()) {
        return fpLive && caller.getReturnType() instanceof DoubleDataType;
      }
      if (cur.getFlowType().isCall() || !cur.getFlowType().isFallthrough()) return false;
      for (var in : cur.getInputObjects()) {
        if (!(in instanceof Register r)) continue;
        var base = r.getBaseRegister();
        if (wordLive && base.equals(wordBase)) return false;
        if (fpLive && base.equals(fpBase)) return true;
      }
      for (var out : cur.getResultObjects()) {
        if (!(out instanceof Register r)) continue;
        var base = r.getBaseRegister();
        if (base.equals(wordBase)) wordLive = false;
        if (base.equals(fpBase)) fpLive = false;
      }
      if (!fpLive) return false;
      cur = cur.getNext();
    }
    return false;
  }

  // All-paths backwards liveness for a non-receiver positional register:
  // DEFINED iff every non-cyclic path reaching `call` writes `targetBase`
  // without subsequently reading it (or hitting a killing call or entry).
  private RegState preparedArg(Instruction call, Register targetBase) {
    var preds = predecessors(call);
    if (preds == null) return RegState.UNKNOWN;
    if (preds.isEmpty()) return RegState.ABSENT;
    var memo = new HashMap<Address, RegState>();
    var visiting = new HashSet<Address>();
    int[] budget = {256};
    boolean sawDefined = false;
    for (var pred : preds) {
      var state = walkBack(pred, targetBase, visiting, memo, budget);
      if (state == RegState.UNKNOWN || state == RegState.ABSENT) return state;
      sawDefined = true;
    }
    return sawDefined ? RegState.DEFINED : RegState.ABSENT;
  }

  private RegState walkBack(Instruction start, Register targetBase,
      Set<Address> visiting, Map<Address, RegState> memo, int[] budget) {
    var startAddr = start.getAddress();
    var cached = memo.get(startAddr);
    if (cached != null) return cached;
    if (visiting.contains(startAddr)) return null; // Back-edge cycle; ignore unless all paths cycle.
    if (--budget[0] < 0) return RegState.UNKNOWN;
    visiting.add(startAddr);
    try {
      var cur = start;
      while (cur != null) {
        if (--budget[0] < 0) return RegState.UNKNOWN;
        if (cur.getFlowType().isCall()) {
          if (!callPreserves(cur, targetBase)) {
            memo.put(startAddr, RegState.ABSENT);
            return RegState.ABSENT;
          }
        } else {
          // Check writes before reads: an instruction reads inputs before writing outputs.
          for (var out : cur.getResultObjects()) {
            if (out instanceof Register r && r.getBaseRegister().equals(targetBase)) {
              memo.put(startAddr, RegState.DEFINED);
              return RegState.DEFINED;
            }
          }
          for (var in : cur.getInputObjects()) {
            if (in instanceof Register r && r.getBaseRegister().equals(targetBase)) {
              memo.put(startAddr, RegState.ABSENT);
              return RegState.ABSENT;
            }
          }
        }
        var preds = predecessors(cur);
        if (preds == null) return RegState.UNKNOWN;
        if (preds.isEmpty()) {
          memo.put(startAddr, RegState.ABSENT);
          return RegState.ABSENT;
        }
        if (preds.size() == 1 && !visiting.contains(preds.get(0).getAddress())
            && !memo.containsKey(preds.get(0).getAddress())) {
          cur = preds.get(0);
          continue;
        }
        boolean sawDefined = false;
        for (var pred : preds) {
          var state = walkBack(pred, targetBase, visiting, memo, budget);
          if (state == null) continue; // Cycle edge
          if (state == RegState.UNKNOWN || state == RegState.ABSENT) {
            memo.put(startAddr, state);
            return state;
          }
          sawDefined = true;
        }
        var res = sawDefined ? RegState.DEFINED : RegState.ABSENT;
        memo.put(startAddr, res);
        return res;
      }
      return RegState.ABSENT;
    } finally {
      visiting.remove(startAddr);
    }
  }

  private List<Instruction> predecessors(Instruction at) {
    if (at.getAddress().equals(caller.getEntryPoint())) return List.of();
    var result = new ArrayList<Instruction>();
    var prev = at.getPrevious();
    if (prev != null && caller.getBody().contains(prev.getAddress())
        && prev.getFlowType().hasFallthrough() && at.getAddress().equals(prev.getFallThrough())) {
      result.add(prev);
    }
    for (var ref : program.getReferenceManager().getReferencesTo(at.getAddress())) {
      if (!ref.getReferenceType().isFlow() || ref.getReferenceType().isCall()) continue;
      var src = program.getListing().getInstructionAt(ref.getFromAddress());
      if (src == null || !caller.getBody().contains(src.getAddress())) return null;
      if (!result.contains(src)) result.add(src);
    }
    return result;
  }

  private boolean callPreserves(Instruction call, Register targetBase) {
    String ccName = null;
    var sig = DartRuntimeCalls.callSignature(program, caller, call.getAddress());
    if (sig != null) {
      ccName = sig.getCallingConventionName();
    } else if (!call.getFlowType().isComputed() && call.getFlows().length == 1) {
      var target = program.getFunctionManager().getFunctionAt(call.getFlows()[0]);
      if (target != null) ccName = target.getCallingConventionName();
    }
    if (ccName == null) return false;
    var model = program.getCompilerSpec().getCallingConvention(ccName);
    if (model == null) return false;
    for (var vn : model.getUnaffectedList()) {
      var reg = program.getRegister(vn.getAddress(), vn.getSize());
      if (reg != null && reg.getBaseRegister().equals(targetBase)) return true;
    }
    return false;
  }
}
