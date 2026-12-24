package ghidart.analysis;

import ghidart.snapshot.DartArguments;
import ghidart.snapshot.DartObjectFacts;
import ghidart.snapshot.DartObjectGraph;
import ghidart.snapshot.DartPoolValues;
import ghidart.target.DartTarget;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DoubleDataType;
import ghidra.program.model.data.FunctionDefinitionDataType;
import ghidra.program.model.data.ParameterDefinition;
import ghidra.program.model.data.ParameterDefinitionImpl;
import ghidra.program.model.data.Undefined8DataType;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;
import ghidra.util.exception.InvalidInputException;
import ghidra.util.task.TaskMonitor;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.scalar.Scalar;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;

/** Match a descriptor to the physical outgoing arguments before Parameter ID
 * discards stores into the caller's argument area as dead locals. */
final class DartArgumentCalls {
  // Bound the cost of local data flow, never the distance between two opcodes.
  private static final int BLOCK_LIMIT = 32;
  private final Program program;
  private final DartObjectFacts facts;
  private final Register args;
  private final Register sp;
  private final long dispatchOffset;

  static boolean inputsOnly(String convention) {
    return "__dart_stack_args".equals(convention)
        || convention != null && convention.startsWith("__dart_args_");
  }

  DartArgumentCalls(Program program) {
    this.program = program;
    facts = DartObjectFacts.open(program);
    dispatchOffset = DartTarget.of(program) == DartTarget.X64
        ? DartThreadAnalyzer.provedThreadOffset(program, "dispatch_table") : -1;
    args = program.getRegister("ARGS");
    sp = program.getCompilerSpec().getStackPointer();
  }

  DartThreadCalls.Contract recognize(Function caller, Instruction call) {
    if (facts == null || !DartAbiAnalyzer.automatic(caller)) return null;
    if (call.getFlowType().isComputed()) {
      var load = previous(caller, call);
      if (load == null) return null;
      var closure = closure(caller, call, load);
      if (closure != null) return closure;
      var switchable = switchableCall(caller, call, load);
      return switchable != null ? switchable : stackDispatch(caller, call, load);
    }
    if (call.getFlows().length != 1) return null;
    var target = program.getFunctionManager().getFunctionAt(call.getFlows()[0]);
    if (target == null || target.isExternal() || target.hasNoReturn()
        || !DartAbiAnalyzer.automatic(target)) return null;
    var load = previous(caller, call);
    if (load == null || !args.equals(load.getRegister(0))
        || !List.of("ldr", "MOV").contains(load.getMnemonicString())) return null;
    var desc = DartArguments.read(facts, load.getAddress());
    if (desc == null || DartFunctionAnalyzer.incomplete(target)) return null;
    if (!stores(caller, load, desc.stack().size(), null, null, -1)) return null;
    var layout = wordLayout(caller, call, target, desc);
    if (layout == null && !desc.stack().isEmpty()) {
      pending.add(new Pending(caller, call, target, desc));
    }
    return layout;
  }

  private Layout wordLayout(Function caller, Instruction call, Function target, DartArguments desc) {
    // A descriptor describes inputs only. Leave established non-word
    // results (including FP and void) to their own calling convention.
    var result = target.getReturn().getVariableStorage();
    if (!result.isUnassignedStorage() && !result.equals(DartTarget.wordResult(program))
        && !DartAbiAnalyzer.consumedAsWord(target)) return null;
    String name = "__dart_args_" + desc.registers();
    var model = program.getCompilerSpec().getCallingConvention(name);
    if (model == null) return null;
    var types = new ghidra.program.model.data.DataType[desc.registers() + 2];
    java.util.Arrays.fill(types, Undefined8DataType.dataType);
    var locations = model.getStorageLocations(program, types, true, false);
    var missing = new HashSet<Register>();
    var names = new ArrayList<String>();
    for (int i = 0; i < desc.registers(); i++) {
      missing.add(locations[i + 1].getRegister());
      names.add("arg" + i);
    }
    names.add("descriptor");
    names.addAll(desc.stack());
    if (!readsInputs(target, new HashSet<>(missing))
        && !forwardedDescriptorInputs(caller, call, target, missing)) return null;
    return new Layout(name, names);
  }

  // Forwarding optional-argument wrappers (e.g. Process.run -> _runNonInteractiveProcess
  // -> _ProcessImpl._start) unpack ARGS in their entry block and pass CPU positional
  // registers unchanged to a deeper helper. When the wrapper proves it uses the
  // descriptor ABI by reading ARGS, accept caller-side all-paths definitions of every
  // proposed CPU input so long as no floating-point positional argument is prepared
  // and the caller does not immediately consume a floating-point result.
  private boolean forwardedDescriptorInputs(Function caller, Instruction call, Function target,
      HashSet<Register> missing) {
    if (missing.isEmpty() || !readsArgs(target) || readsFloatResultAfter(caller, call)) return false;
    for (var reg : missing) {
      if (DartRegisterLiveness.mustDefine(program, caller, call, reg.getBaseRegister())
          != DartRegisterLiveness.State.DEFINED) return false;
    }
    for (var fpName : DartTarget.of(program).abi().fpPositional()) {
      var fpReg = program.getRegister(fpName);
      if (fpReg != null && DartRegisterLiveness.preparedArg(program, caller, call,
          fpReg.getBaseRegister()) != DartRegisterLiveness.State.ABSENT) return false;
    }
    return true;
  }

  private boolean readsArgs(Function target) {
    var at = program.getListing().getInstructionAt(target.getEntryPoint());
    for (int i = 0; i < BLOCK_LIMIT && at != null && target.getBody().contains(at.getAddress()); i++) {
      for (var input : at.getInputObjects()) {
        if (input instanceof Register reg && args.equals(reg.getBaseRegister())) return true;
      }
      for (var out : at.getResultObjects()) {
        if (out instanceof Register reg && args.equals(reg.getBaseRegister())) return false;
      }
      var flow = at.getFlowType();
      if (flow.isCall() || flow.isTerminal()) break;
      if (!flow.isFallthrough() && !flow.isConditional()) break;
      var fall = at.getFallThrough();
      at = fall == null ? null : program.getListing().getInstructionAt(fall);
    }
    return false;
  }

  private boolean readsFloatResultAfter(Function caller, Instruction call) {
    var fpStorage = DartTarget.resultStorage(program, DoubleDataType.dataType);
    var fpReg = fpStorage.getRegister();
    if (fpReg == null || call.getFallThrough() == null) return false;
    var fpBase = fpReg.getBaseRegister();
    var at = program.getListing().getInstructionAt(call.getFallThrough());
    for (int i = 0; i < 8 && at != null && caller.getBody().contains(at.getAddress()); i++) {
      for (var input : at.getInputObjects()) {
        if (input instanceof Register reg && fpBase.equals(reg.getBaseRegister())) return true;
      }
      for (var out : at.getResultObjects()) {
        if (out instanceof Register reg && fpBase.equals(reg.getBaseRegister())) return false;
      }
      if (!at.getFlowType().isFallthrough()) break;
      at = at.getNext();
    }
    return false;
  }

  private record Pending(Function caller, Instruction call, Function target, DartArguments desc) {}
  private final List<Pending> pending = new ArrayList<>();

  // The optional-argument prologue may branch before reading a parameter.
  // Let Parameter ID follow those branches. The descriptor constrains the
  // count, and the managed prototype must reproduce every observed location.
  void completeLayouts(AddressSetView analyzed, TaskMonitor monitor, MessageLog log)
      throws CancelledException {
    for (var site : pending) {
      monitor.checkCancelled();
      if (!analyzed.contains(site.target.getEntryPoint())
          && DartFunctionFacts.needsPreparation(program, site.target)) continue;
      var address = site.call.getAddress();
      if (DartRuntimeCalls.callSignature(program, site.caller, address) != null) continue;
      try {
        var signature = inferredLayout(site.target, site.desc);
        if (signature != null) DartThreadCalls.install(program, site.caller, address, signature);
      } catch (InvalidInputException e) {
        log.appendMsg("Dart ABI", "Argument layout rejected at " + address + ": " + e.getMessage());
      }
    }
  }

  private FunctionDefinitionDataType inferredLayout(Function target, DartArguments desc)
      throws InvalidInputException {
    if (target.isThunk() || target.getSignatureSource() != SourceType.ANALYSIS
        || !DartAbiAnalyzer.automatic(target)) return null;
    var params = target.getParameters();
    int n = desc.registers();
    if (params.length != n + 1 || !args.equals(params[n].getRegister())) return null;

    // dart_calling_conventions.cc allocates CPU and FPU inputs separately.
    // Physical storage survives optimization, original interleaving may not.
    var types = new DataType[params.length + 1 + desc.stack().size()];
    java.util.Arrays.fill(types, Undefined8DataType.dataType);
    if (target.getReturnType() instanceof DoubleDataType) types[0] = DoubleDataType.dataType;
    int cpu = n;
    var names = new ArrayList<String>();
    for (int i = 0; i < n; i++) {
      var reg = params[i].getRegister();
      if (reg == null) return null;
      if (params[i].getDataType() instanceof DoubleDataType) {
        types[i + 1] = DoubleDataType.dataType;
        cpu--;
      }
    }
    String convention = "__dart_args_" + cpu;
    var model = program.getCompilerSpec().getCallingConvention(convention);
    if (model == null) return null;
    var locations = model.getStorageLocations(program, types, true, false);
    if (!locations[0].equals(target.getReturn().getVariableStorage())) return null;
    for (int i = 0; i < params.length; i++) {
      var reg = locations[i + 1].getRegister();
      if (reg == null || !reg.getAddress().equals(params[i].getRegister().getAddress())) return null;
      names.add(i == n ? "descriptor" : reg.getName());
    }
    names.addAll(desc.stack());
    var signature = new FunctionDefinitionDataType(convention, program.getDataTypeManager());
    signature.setCallingConvention(convention);
    signature.setReturnType(types[0]);
    var inputs = new ParameterDefinition[names.size()];
    for (int i = 0; i < inputs.length; i++) {
      inputs[i] = new ParameterDefinitionImpl(names.get(i), types[i + 1], null);
    }
    signature.setArguments(inputs);
    return signature;
  }

  // Count minus stack size includes floating-point arguments. Require every
  // proposed CPU input to be live at entry. Caller writes alone may be scratch
  // values, and unchanged inputs may pass straight through the caller.
  private boolean readsInputs(Function target, HashSet<Register> missing) {
    if (missing.isEmpty()) return true;
    var at = program.getListing().getInstructionAt(target.getEntryPoint());
    for (int i = 0; i < BLOCK_LIMIT && at != null && target.getBody().contains(at.getAddress()); i++) {
      if (!at.getFlowType().isFallthrough()) break;
      for (var input : at.getInputObjects()) {
        if (input instanceof Register reg) missing.remove(reg);
      }
      if (missing.isEmpty()) return true;
      for (var out : at.getResultObjects()) {
        if (out instanceof Register reg && missing.contains(reg.getBaseRegister())) return false;
      }
      at = at.getNext();
    }
    return false;
  }

  // ClosureCallInstr::EmitNativeCode (il_arm64.cc, il_x64.cc). The cached
  // entry moves between SDKs. Require a tagged field of the closure register
  // and the same value as positional argument zero on the outgoing stack.
  private Layout closure(Function caller, Instruction call, Instruction load) {
    boolean arm = DartTarget.of(program) == DartTarget.ARM64;
    if (!(arm ? "ldur" : "MOV").equals(load.getMnemonicString())
        || !java.util.Objects.equals(call.getRegister(0), load.getRegister(0))
        || !program.getRegister(arm ? "x2" : "RCX").equals(load.getRegister(0))) return null;
    var base = program.getRegister(arm ? "x0" : "RAX");
    var mem = load.getOpObjects(1);
    if (mem.length != 2 || !base.equals(mem[0]) || !(mem[1] instanceof Scalar field)
        || field.getSignedValue() < 0 || (field.getSignedValue() + 1) % 4 != 0) return null;
    var descriptor = definition(caller, load, args);
    if (descriptor == null || !args.equals(descriptor.getRegister(0))
        || !(arm ? "ldr" : "MOV").equals(descriptor.getMnemonicString())) return null;
    var desc = DartArguments.read(facts, descriptor.getAddress());
    if (desc == null || desc.stackReceiverSlot() < 0) return null;
    if (!stores(caller, load, desc.stack().size(), null, base, desc.stackReceiverSlot())) return null;
    return stackLayout(desc, "closure");
  }

  // EmitSwitchableCall (il_arm64.cc, il_x64.cc): adjacent patchable PP pair
  // [targetCode, UnlinkedCall] loaded into (LR, x5) on ARM64 or (RCX, RBX) on
  // x64, preceded by reloading the receiver from [SP + receiverSlot*8] into
  // x0/RDX (and clearing ARGS on ARM64). The UnlinkedCall's ArgumentsDescriptor
  // gives the exact all-stack outgoing layout and selector name.
  private Layout switchableCall(Function caller, Instruction call, Instruction load) {
    if (program.getCompilerSpec().getCallingConvention("__dart_stack_args") == null) return null;
    boolean arm = DartTarget.of(program) == DartTarget.ARM64;
    var targetReg = call.getRegister(0);
    var icReg = program.getRegister(arm ? "x5" : "RBX");
    var recvReg = program.getRegister(arm ? "x0" : "RDX");
    if (targetReg == null || icReg == null || recvReg == null
        || targetReg.equals(icReg)) return null;

    DartPoolValues.SlotInfo targetSlot = null;
    DartPoolValues.SlotInfo unlinkedSlot = null;
    Instruction earliestLoad = load;

    if (arm && "ldp".equals(load.getMnemonicString())
        && targetReg.equals(load.getRegister(0)) && icReg.equals(load.getRegister(1))) {
      for (var edge : DartObjectGraph.from(program, load.getAddress())) {
        if (edge.getReferenceType() != ghidra.program.model.symbol.RefType.READ) continue;
        var slot = DartPoolValues.describeSlotRecord(facts, edge.getToAddress());
        if (slot == null) continue;
        if (slot.kind() == DartPoolValues.Kind.UNLINKED_CALL) {
          if (unlinkedSlot != null) return null;
          unlinkedSlot = slot;
        } else {
          if (targetSlot != null) return null;
          targetSlot = slot;
        }
      }
    } else {
      // Paired single loads (standard x64 MOV RCX,[PP+k]; MOV RBX,[PP+k+8],
      // or older ARM64 ldr LR,[PP+k]; ldr x5,[PP+k+8]).
      var prev = previous(caller, load);
      if (prev == null) return null;
      String loadMnem = arm ? "ldr" : "MOV";
      if (!loadMnem.equals(load.getMnemonicString())
          || !loadMnem.equals(prev.getMnemonicString())) return null;
      Instruction targetIns = null, icIns = null;
      if (icReg.equals(load.getRegister(0)) && targetReg.equals(prev.getRegister(0))) {
        icIns = load;
        targetIns = prev;
      } else if (targetReg.equals(load.getRegister(0)) && icReg.equals(prev.getRegister(0))) {
        targetIns = load;
        icIns = prev;
      } else {
        return null;
      }
      unlinkedSlot = singleReadSlot(icIns);
      targetSlot = singleReadSlot(targetIns);
      earliestLoad = prev;
    }

    if (unlinkedSlot == null || targetSlot == null
        || unlinkedSlot.kind() != DartPoolValues.Kind.UNLINKED_CALL
        || !targetSlot.patchable()
        || targetSlot.ppOffset() + 8 != unlinkedSlot.ppOffset()) return null;

    var targetObj = facts.resolve(unlinkedSlot.targetRecord());
    if (targetObj == null || targetObj.json() == null) return null;
    var json = targetObj.json();
    String selector = null;
    ghidra.program.model.address.Address descAddr = null;
    if (json.has("callSite") && json.get("callSite").isJsonObject()) {
      var cs = json.getAsJsonObject("callSite");
      if (!"UnlinkedCall".equals(DartObjectFacts.str(cs, "kind"))) return null;
      selector = DartObjectFacts.str(cs, "selector");
      String descStr = DartObjectFacts.str(cs, "descriptor");
      if (descStr != null) descAddr = program.getAddressFactory().getAddress(descStr);
    }
    if (descAddr == null) {
      var refs = DartObjectFacts.serializedRefs(json);
      if (refs != null && refs.size() >= 2) {
        descAddr = facts.refAddress(targetObj.address(), refs.get(1).getAsInt());
      }
    }
    var desc = DartArguments.readDescriptor(facts, descAddr);
    if (desc == null || desc.registers() != 0
        || desc.stackReceiverSlot() < 0 || desc.stack().isEmpty()) return null;

    long expectedRecvOffset = desc.stackReceiverSlot() * 8L;
    var recvLoad = findStackLoad(caller, earliestLoad, recvReg, expectedRecvOffset);
    if (recvLoad == null) return null;
    if (!stores(caller, recvLoad, desc.stack().size(), null, null, -1)) return null;

    var names = new ArrayList<>(desc.stack());
    names.set(desc.stackReceiverSlot(), "receiver");
    String comment = selector != null && !selector.isBlank()
        ? "SwitchableCall: " + selector : null;
    return new Layout("__dart_stack_args", names, comment);
  }

  private DartPoolValues.SlotInfo singleReadSlot(Instruction ins) {
    DartPoolValues.SlotInfo found = null;
    for (var edge : DartObjectGraph.from(program, ins.getAddress())) {
      if (edge.getReferenceType() != ghidra.program.model.symbol.RefType.READ) continue;
      var slot = DartPoolValues.describeSlotRecord(facts, edge.getToAddress());
      if (slot == null) continue;
      if (found != null) return null;
      found = slot;
    }
    return found;
  }

  private Instruction findStackLoad(Function caller, Instruction before, Register targetReg,
      long expectedOffset) {
    boolean arm = DartTarget.of(program) == DartTarget.ARM64;
    var at = before;
    for (int i = 0; i < 6; i++) {
      at = previous(caller, at);
      if (at == null) return null;
      for (var out : at.getResultObjects()) {
        if (out instanceof Register r && r.getBaseRegister().equals(sp)) return null;
      }
      if (targetReg.equals(at.getRegister(0))) {
        String mnem = at.getMnemonicString();
        if (arm ? (!"ldr".equals(mnem) && !"ldur".equals(mnem)) : !"MOV".equals(mnem)) return null;
        Long off = spStoreOffset(at, 1);
        return off != null && off == expectedOffset ? at : null;
      }
      for (var out : at.getResultObjects()) {
        if (out instanceof Register r && r.getBaseRegister().equals(targetReg.getBaseRegister())) {
          return null;
        }
      }
    }
    return null;
  }

  private static Layout stackLayout(DartArguments desc, String receiver) {
    var names = new ArrayList<>(desc.stack());
    names.set(desc.stackReceiverSlot(), receiver);
    names.add(0, "descriptor");
    return new Layout("__dart_args_0", names);
  }

  private record DispatchHeader(Instruction header, Register receiver,
      Instruction smiJoin, Instruction smiStart) {
    Instruction anchor() { return smiJoin != null ? smiJoin : header; }
  }

  private DispatchHeader matchDispatch(Function caller, Instruction call, Instruction load) {
    if (facts == null) return null;
    int bits = facts.classIdBits();
    if (bits != 16 && bits != 20) return null;
    Register index;
    switch (DartTarget.of(program)) {
      case ARM64 -> {
        if (!"ldr".equals(load.getMnemonicString()) || load.getRegister(0) == null
            || !load.getRegister(0).equals(call.getRegister(0))) return null;
        var mem = load.getOpObjects(1);
        if (mem.length != 3 || !program.getRegister("GDT").equals(mem[0])
            || !(mem[1] instanceof Register reg) || !(mem[2] instanceof Scalar scale)
            || scale.getValue() != 3) return null;
        index = reg;
      }
      case X64 -> {
        if (dispatchOffset < 0 || !"dispatch_table".equals(DartX64Helpers.proveThreadRole(load, dispatchOffset))) return null;
        var ops = call.getOpObjects(0);
        if (ops.length < 2 || !(ops[1] instanceof Register reg)) return null;
        index = reg;
        if (index.equals(load.getRegister(0))) return null;
      }
      default -> throw new AssertionError();
    }
    return dispatchHeader(caller, load, index, bits);
  }

  /** Prove that `call` is a non-descriptor, non-stack register-passed GDT
   * dispatch whose receiver reaches the ABI receiver register (`x1`/`RDI`). */
  boolean proveRegisterDispatch(Function caller, Instruction call) {
    if (facts == null || !call.getFlowType().isComputed() || !call.getFlowType().isCall()) return false;
    var load = previous(caller, call);
    if (load == null) return false;
    var dispatch = matchDispatch(caller, call, load);
    if (dispatch == null) return false;
    var descriptor = definition(caller, load, args);
    if (descriptor != null && args.equals(descriptor.getRegister(0))
        && List.of("ldr", "MOV").contains(descriptor.getMnemonicString())
        && DartArguments.read(facts, descriptor.getAddress()) != null) return false;
    var at = load;
    for (int i = 0; i < BLOCK_LIMIT && at != null; i++) {
      if (hasOutgoingStackStore(at)) return false;
      boolean spWrite = false;
      for (var out : at.getResultObjects()) {
        if (out instanceof Register r && r.getBaseRegister().equals(sp)) {
          spWrite = true;
          break;
        }
      }
      if (spWrite) break;
      at = previous(caller, at);
    }
    var receiverReg = program.getRegister(DartTarget.of(program).abi().receiver());
    return receiverReg != null && receiverInRegister(caller, load, dispatch, receiverReg);
  }

  /** Build a pre-Parameter-ID contract for a proved non-descriptor, non-stack
   * register-passed GDT call, recovering both locally-prepared positional args
   * and unmodified pass-through caller args (e.g. SharedPreferences::getString
   * forwarding `key` into Map.operator[]). Tagged "dispatch_reg" so
   * DartDispatchCalls can upgrade it whenever concrete target narrowing yields
   * a sharper signature.
   */
  DartThreadCalls.Contract registerDispatchContract(Function caller, Instruction call) {
    if (!DartAbiAnalyzer.automatic(caller)) return null;
    try {
      var sig = registerDispatchSignature(caller, call, null);
      if (sig == null) return null;
      var names = new ArrayList<String>();
      var types = new ArrayList<DataType>();
      for (var arg : sig.getArguments()) {
        names.add(arg.getName());
        types.add(arg.getDataType());
      }
      String cc = sig.getCallingConventionName();
      DataType ret = sig.getReturnType();
      return new DartThreadCalls.Contract() {
        public String name() { return cc; }
        public List<String> parameters() { return names; }
        public List<DataType> parameterTypes() { return types; }
        public DataType returnType() { return ret; }
        public boolean noReturn() { return false; }
        public String prototype(Program p) { return null; }
      };
    } catch (InvalidInputException e) {
      return null;
    }
  }

  /** Recover the proved receiver plus contiguous CPU/FP positional arguments
   * for a non-descriptor register-passed GDT call. Supports both locally
   * prepared arguments and pure pass-through arguments supplied by all direct
   * callers of {@code caller}.
   */
  FunctionDefinitionDataType registerDispatchSignature(Function caller, Instruction call,
      ghidra.program.model.pcode.PcodeOp op) throws InvalidInputException {
    if (call == null || !proveRegisterDispatch(caller, call)) return null;

    var abi = DartTarget.of(program).abi();
    var argTypes = new ArrayList<DataType>();
    var argNames = new ArrayList<String>();
    argTypes.add(ghidra.program.model.data.Undefined.getUndefinedDataType(8));
    argNames.add("receiver");

    int cpuCount = 0;
    for (int i = 1; i < abi.cpuPositional().size(); i++) {
      var reg = program.getRegister(abi.cpuPositional().get(i));
      if (reg == null) return null;
      var base = reg.getBaseRegister();
      var state = DartRegisterLiveness.preparedArg(program, caller, call, base);
      if (state == DartRegisterLiveness.State.UNKNOWN) return null;
      if (state == DartRegisterLiveness.State.ABSENT
          && !isPassThroughArg(caller, call, base, 2, new HashSet<>())) {
        break;
      }
      cpuCount++;
      argTypes.add(ghidra.program.model.data.Undefined.getUndefinedDataType(8));
      argNames.add("arg" + cpuCount);
    }
    int fpCount = 0;
    for (var name : abi.fpPositional()) {
      var reg = program.getRegister(name);
      if (reg == null) return null;
      var state = DartRegisterLiveness.preparedArg(program, caller, call, reg.getBaseRegister());
      if (state == DartRegisterLiveness.State.UNKNOWN) return null;
      if (state == DartRegisterLiveness.State.ABSENT) break;
      fpCount++;
      argTypes.add(DoubleDataType.dataType);
      argNames.add("fpArg" + fpCount);
    }

    var spec = program.getCompilerSpec();
    var model = spec.getDefaultCallingConvention();
    var pair = spec.getCallingConvention("__dart_pair");
    var pairType = ghidra.program.model.data.Undefined.getUndefinedDataType(16);
    var joined = pair == null ? ghidra.program.model.listing.VariableStorage.UNASSIGNED_STORAGE
        : pair.getStorageLocations(program, new DataType[] {pairType}, true, false)[0];
    boolean both = joined.isCompoundStorage()
        && DartAbiAnalyzer.pairUseAt(caller, call, joined.getVarnodes()) == DartAbiAnalyzer.PairUse.BOTH;
    DataType returnType;
    if (both) {
      model = pair;
      returnType = pairType;
    } else if (consumesFloatResult(caller, call, op)) {
      returnType = DoubleDataType.dataType;
    } else {
      returnType = ghidra.program.model.data.Undefined.getUndefinedDataType(8);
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

    var argsDef = new ParameterDefinition[argTypes.size()];
    for (int i = 0; i < argsDef.length; i++) {
      argsDef[i] = new ParameterDefinitionImpl(argNames.get(i), argTypes.get(i), null);
    }
    var signature = new FunctionDefinitionDataType("dispatch_reg", program.getDataTypeManager());
    signature.setCallingConvention(model.getName());
    signature.setReturnType(returnType);
    signature.setArguments(argsDef);
    return signature;
  }

  private boolean isPassThroughArg(Function caller, Instruction call, Register targetBase,
      int depth, HashSet<ghidra.program.model.address.Address> seen) {
    if (depth <= 0 || !seen.add(caller.getEntryPoint())) return false;
    if (!DartRegisterLiveness.unmodifiedAndUnread(program, caller, call, targetBase)) {
      return false;
    }
    int directCallers = 0;
    for (var ref : program.getReferenceManager().getReferencesTo(caller.getEntryPoint())) {
      if (!ref.getReferenceType().isCall()) continue;
      var site = program.getListing().getInstructionAt(ref.getFromAddress());
      if (site == null || site.getFlowType().isComputed()) continue;
      var owner = program.getFunctionManager().getFunctionContaining(site.getAddress());
      if (owner == null || owner.equals(caller)) continue;
      var state = DartRegisterLiveness.preparedArg(program, owner, site, targetBase);
      if (state == DartRegisterLiveness.State.UNKNOWN) return false;
      if (state == DartRegisterLiveness.State.ABSENT
          && !isPassThroughArg(owner, site, targetBase, depth - 1, seen)) {
        return false;
      }
      if (++directCallers > 32) return false;
    }
    return directCallers > 0;
  }

  private boolean consumesFloatResult(Function caller, Instruction call,
      ghidra.program.model.pcode.PcodeOp op) {
    var fpStorage = DartTarget.resultStorage(program, DoubleDataType.dataType);
    var wordStorage = DartTarget.wordResult(program);
    if (!fpStorage.isRegisterStorage() || !wordStorage.isRegisterStorage()) return false;
    var fpReg = program.getRegister(fpStorage.getFirstVarnode().getAddress(), 8);
    var wordReg = program.getRegister(wordStorage.getFirstVarnode().getAddress(), 8);
    if (fpReg == null || wordReg == null) return false;
    var fpBase = fpReg.getBaseRegister();
    var wordBase = wordReg.getBaseRegister();
    if (op != null && op.getOutput() != null) {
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

  private boolean hasOutgoingStackStore(Instruction at) {
    int dest = storeDestOperand(at);
    if (dest < 0 || at.getRegister(dest) != null) return false;
    Long offset = spStoreOffset(at, dest);
    return offset != null && offset >= 0;
  }

  // Follow the actual index of a GDT load and verify outgoing argument
  // locations against the receiver whose class ID selected the table slot.
  private Layout stackDispatch(Function caller, Instruction call, Instruction load) {
    if (program.getCompilerSpec().getCallingConvention("__dart_stack_args") == null) return null;
    var dispatch = matchDispatch(caller, call, load);
    if (dispatch == null) return null;
    // EmitDispatchTableCall loads ARGS before indexing GDT. Handle both
    // all-stack descriptor calls and register+optional-stack descriptor calls.
    var descriptor = definition(caller, load, args);
    if (descriptor != null && args.equals(descriptor.getRegister(0))
        && List.of("ldr", "MOV").contains(descriptor.getMnemonicString())) {
      var desc = DartArguments.read(facts, descriptor.getAddress());
      if (desc == null) return null;
      if (desc.registers() == 0 && desc.stackReceiverSlot() >= 0) {
        if (!stores(caller, load, desc.stack().size(), dispatch,
            dispatch.receiver(), desc.stackReceiverSlot())) return null;
        return stackLayout(desc, "receiver");
      }
      if (desc.registers() > 0) {
        return registerDescriptorDispatch(caller, load, dispatch, desc);
      }
      return null;
    }
    return nonDescriptorStackDispatch(caller, load, dispatch);
  }

  // Register-passed dispatch with an ArgumentsDescriptor (e.g. String.contains,
  // List.sublist). Verify receiver in ABI register 0, explicit CPU definitions
  // for all remaining register arguments, no floating-point argument writes,
  // and all outgoing stack stores.
  private Layout registerDescriptorDispatch(Function caller, Instruction load,
      DispatchHeader dispatch, DartArguments desc) {
    int n = desc.registers();
    String convention = "__dart_args_" + n;
    var model = program.getCompilerSpec().getCallingConvention(convention);
    if (model == null) return null;
    var types = new DataType[n + 2];
    java.util.Arrays.fill(types, Undefined8DataType.dataType);
    var locations = model.getStorageLocations(program, types, true, false);
    var receiverReg = locations[1].getRegister();
    if (receiverReg == null
        || !receiverInRegister(caller, load, dispatch, receiverReg)) return null;
    if (!stores(caller, load, desc.stack().size(), null, null, -1)) return null;
    // Verify each non-receiver register input is explicitly written in the
    // straight-line setup block and, when non-receiver register inputs exist,
    // no floating-point input register is written (an unboxed double shares
    // desc.registers()).
    var missing = new HashSet<Register>();
    for (int i = 1; i < n; i++) {
      var reg = locations[i + 1].getRegister();
      if (reg == null) return null;
      missing.add(reg);
    }
    if (n > 1) {
      var stopAt = dispatch.smiStart() != null ? dispatch.smiStart() : dispatch.header();
      var at = load;
      for (int i = 0; i < BLOCK_LIMIT; i++) {
        at = previousStep(caller, at, dispatch);
        if (at == null) break;
        for (var out : at.getResultObjects()) {
          if (!(out instanceof Register reg)) continue;
          var base = reg.getBaseRegister();
          if (isFloatArgRegister(base)) return null;
          missing.remove(base);
        }
        if (missing.isEmpty() && at.getAddress().compareTo(stopAt.getAddress()) <= 0) break;
      }
      if (!missing.isEmpty()) return null;
    }
    var names = new ArrayList<String>();
    names.add("receiver");
    for (int i = 1; i < n; i++) names.add("arg" + i);
    names.add("descriptor");
    names.addAll(desc.stack());
    return new Layout(convention, names);
  }

  private boolean receiverInRegister(Function caller, Instruction load, DispatchHeader dispatch,
      Register target) {
    // Walk backwards from load to the header load (or Smi-guard join),
    // tracking which register must equal `dispatch.receiver()`.
    var anchor = dispatch.smiJoin() != null ? dispatch.smiJoin() : dispatch.header();
    if (anchor == null) return false;
    boolean isJoin = dispatch.smiJoin() != null;
    var need = target;
    var at = load;
    for (int i = 0; i < BLOCK_LIMIT; i++) {
      boolean atAnchor = at.getAddress().equals(anchor.getAddress());
      if (atAnchor && !isJoin) {
        // Header load reads [receiver - 1]; make sure it did not clobber `need`.
        for (var out : at.getResultObjects()) {
          if (out instanceof Register reg && reg.getBaseRegister().equals(need)) return false;
        }
        return need.equals(dispatch.receiver());
      }
      if (at != load || atAnchor) {
        for (var out : at.getResultObjects()) {
          if (!(out instanceof Register reg) || !reg.getBaseRegister().equals(need)) continue;
          // Only a straight 64-bit register copy transfers receiver identity.
          if (List.of("mov", "MOV").contains(at.getMnemonicString())
              && need.equals(at.getRegister(0))
              && at.getRegister(1) != null && at.getRegister(1).getMinimumByteSize() == 8) {
            need = at.getRegister(1);
          } else {
            return false;
          }
        }
      }
      if (atAnchor) {
        return need.equals(dispatch.receiver());
      }
      at = previous(caller, at);
      if (at == null) return false;
    }
    return false;
  }

  private static boolean isFloatArgRegister(Register base) {
    String name = base.getName();
    if ((name.startsWith("XMM") || name.startsWith("YMM") || name.startsWith("ZMM"))
        && name.length() <= 5) {
      try {
        int idx = Integer.parseInt(name.substring(3));
        return idx >= 0 && idx < 15;
      } catch (NumberFormatException ignored) {}
    }
    if (name.length() >= 2 && name.length() <= 3
        && "dqvz".indexOf(name.charAt(0)) >= 0) {
      try {
        int idx = Integer.parseInt(name.substring(1));
        return idx >= 0 && idx < 31;
      } catch (NumberFormatException ignored) {}
    }
    return false;
  }

  // Non-descriptor stack-passed GDT call (e.g. get:length, operator==,
  // operator[]). Outgoing stack slots [SP + 0 .. SP + (words-1)*8] hold
  // arguments in reverse order with the CID receiver in the highest slot.
  private Layout nonDescriptorStackDispatch(Function caller, Instruction load,
      DispatchHeader dispatch) {
    int maxWords = 8;
    var slots = new java.util.BitSet();
    int receiverSlot = -1;
    boolean sawHeader = dispatch.smiJoin() != null;
    boolean clobberedReceiver = false;
    var anchor = dispatch.anchor();
    var at = load;
    for (int i = 0; i < BLOCK_LIMIT; i++) {
      at = previousStep(caller, at, dispatch);
      if (at == null) break;
      boolean isHeader = anchor != null && at.getAddress().equals(anchor.getAddress());
      for (var out : at.getResultObjects()) {
        if (!(out instanceof Register reg)) continue;
        if (reg.getBaseRegister().equals(sp)) { at = null; break; }
        if (reg.getBaseRegister().equals(dispatch.receiver())) {
          if (sawHeader != (receiverSlot >= 0) && !(isHeader && receiverSlot >= 0)) {
            clobberedReceiver = true;
          }
        }
      }
      if (at == null || clobberedReceiver) break;
      sawHeader |= isHeader;
      int storedReceiver = recordStackStore(at, slots, maxWords, dispatch.receiver(), -1);
      if (storedReceiver == STORE_INVALID) return null;
      if (storedReceiver == STORE_UNKNOWN) break;
      if (storedReceiver >= 0 && receiverSlot < 0) receiverSlot = storedReceiver;
    }
    if (clobberedReceiver || !sawHeader || receiverSlot < 0) return null;
    int words = receiverSlot + 1;
    if (slots.cardinality() != words || slots.nextClearBit(0) != words) return null;
    if (words == 1) return new Layout("__dart_stack_args", List.of("receiver"));
    if (words == 2) return new Layout("__dart_stack_args", List.of("argument", "receiver"));
    var names = new ArrayList<String>(words);
    for (int i = words - 1; i >= 1; i--) names.add("arg" + i);
    names.add("receiver");
    return new Layout("__dart_stack_args", names);
  }

  // Trace the GDT index back to the tagged header load [receiver - 1],
  // supporting both direct loads and Smi-guarded CID loads (tbz/TEST #1).
  private DispatchHeader dispatchHeader(Function caller, Instruction load, Register index, int bits) {
    boolean arm = DartTarget.of(program) == DartTarget.ARM64;
    var at = load;
    if (arm) {
      at = definition(caller, at, index);
      // EmitDispatchTableCall adds selector_offset - kOriginElement.
      // AddImmediate can emit a move, subtraction, or addition (including mov+movk).
      if (at == null || !List.of("mov", "sub", "add").contains(at.getMnemonicString())
          || at.getRegister(1) == null || !index.equals(at.getRegister(0))) return null;
      var offset = at.getNumOperands() > 2 ? at.getRegister(2) : null;
      if (offset != null && !isImmediateBuild(caller, at, offset)) return null;
      index = at.getRegister(1);
    }
    var shift = definition(caller, at, index);
    // The register allocator can copy the class ID to the dispatch ABI register.
    if (shift != null && (arm ? "mov" : "MOV").equals(shift.getMnemonicString())
        && shift.getRegister(1) != null && index.equals(shift.getRegister(0))) {
      shift = definition(caller, shift, shift.getRegister(1));
    }
    if (shift != null) {
      return headerFromShift(caller, shift, bits, null);
    }
    // Check Smi-guarded CID diamond: mov cid,#kSmiCid; tbz/TEST recv,#1,join;
    // ldur/MOV cid,[recv-1]; ubfx/SHR cid,...; join: ...
    return smiGuardedHeader(caller, at, index, bits);
  }

  private DispatchHeader headerFromShift(Function caller, Instruction shift, int bits,
      Instruction smiJoin) {
    boolean arm = DartTarget.of(program) == DartTarget.ARM64;
    if (shift == null || !(arm ? "ubfx" : "SHR").equals(shift.getMnemonicString())
        || !immediate(shift, arm ? 2 : 1, Integer.SIZE - bits)) return null;
    if (arm) {
      if (!immediate(shift, 3, bits)) return null;
    } else if (shift.getRegister(0) == null
        || shift.getRegister(0).getMinimumByteSize() != Integer.BYTES) return null;
    var source = shift.getRegister(arm ? 1 : 0);
    if (source == null) return null;
    var header = definition(caller, shift, source);
    if (header == null || !(arm ? "ldur" : "MOV").equals(header.getMnemonicString())
        || !source.equals(header.getRegister(0))) return null;
    var mem = header.getOpObjects(1);
    if (mem.length != 2 || !(mem[0] instanceof Register receiver)
        || !(mem[1] instanceof Scalar offset) || offset.getSignedValue() != -1) return null;
    return new DispatchHeader(header, receiver, smiJoin, null);
  }

  // EmitLoadClassId on a nullable/Smi receiver branches around [recv - 1]
  // when bit 0 is clear (kSmiTag == 0). Verify both sides of that diamond.
  private DispatchHeader smiGuardedHeader(Function caller, Instruction at, Register cidReg, int bits) {
    boolean arm = DartTarget.of(program) == DartTarget.ARM64;
    // Walk back within the post-join block to the join target instruction.
    Instruction join = at;
    for (int i = 0; i < BLOCK_LIMIT && join != null; i++) {
      boolean hasFlowRef = false;
      Instruction branch = null;
      for (var ref : program.getReferenceManager().getReferencesTo(join.getAddress())) {
        if (!ref.getReferenceType().isFlow()) continue;
        if (hasFlowRef) return null;
        hasFlowRef = true;
        branch = program.getListing().getInstructionAt(ref.getFromAddress());
      }
      if (hasFlowRef) {
        if (branch == null || !caller.getBody().contains(branch.getAddress())) return null;
        var shift = join.getPrevious();
        if (shift == null || !join.getAddress().equals(shift.getFallThrough())) return null;
        if (shift.getRegister(0) == null
            || !shift.getRegister(0).getBaseRegister().equals(cidReg.getBaseRegister())) return null;
        var header = headerFromShift(caller, shift, bits, join);
        if (header == null || cidReg.getBaseRegister().equals(header.receiver().getBaseRegister())) {
          return null;
        }
        if (arm) {
          if (!"tbz".equals(branch.getMnemonicString()) || !immediate(branch, 1, 0)
              || branch.getRegister(0) == null
              || !branch.getRegister(0).getBaseRegister().equals(header.receiver())) return null;
          var smi = branch.getPrevious();
          if (smi == null || !"mov".equals(smi.getMnemonicString())
              || !cidReg.getBaseRegister().equals(smi.getRegister(0) == null ? null : smi.getRegister(0).getBaseRegister())
              || smi.getScalar(1) == null) return null;
          return new DispatchHeader(header.header(), header.receiver(), join, smi);
        }
        // x64: TEST reg8, 1; [MOV cidReg, kSmiCid]; JZ join; MOV r32,[reg-1]; SHR r32,12
        // (MOV preserves EFLAGS, so x64 codegen often places MOV cid, kSmiCid between TEST and JZ.)
        if (!"JZ".equals(branch.getMnemonicString())) return null;
        var test = branch.getPrevious();
        if (test != null && "MOV".equals(test.getMnemonicString())
            && test.getRegister(0) != null
            && test.getRegister(0).getBaseRegister().equals(cidReg.getBaseRegister())
            && test.getScalar(1) != null) {
          test = test.getPrevious();
        }
        if (test == null || !"TEST".equals(test.getMnemonicString()) || !immediate(test, 1, 1)
            || test.getRegister(0) == null
            || !test.getRegister(0).getBaseRegister().equals(header.receiver())) return null;
        return new DispatchHeader(header.header(), header.receiver(), join, test);
      }
      var prev = join.getPrevious();
      if (prev == null || !join.getAddress().equals(prev.getFallThrough())
          || !caller.getBody().contains(prev.getAddress())) return null;
      for (var out : prev.getResultObjects()) {
        if (out instanceof Register r && r.getBaseRegister().equals(cidReg.getBaseRegister())) return null;
      }
      join = prev;
    }
    return null;
  }

  private boolean isImmediateBuild(Function caller, Instruction at, Register offset) {
    var cursor = at;
    for (int step = 0; step < 4; step++) {
      var def = definition(caller, cursor, offset);
      if (def == null) return false;
      String mnem = def.getMnemonicString();
      if ("mov".equals(mnem) && def.getScalar(1) != null) return true;
      if ("movk".equals(mnem) && def.getScalar(1) != null) {
        cursor = def;
        continue;
      }
      return false;
    }
    return false;
  }

  private Instruction definition(Function caller, Instruction at, Register register) {
    for (int i = 0; i < BLOCK_LIMIT; i++) {
      at = previous(caller, at);
      if (at == null) break;
      for (var out : at.getResultObjects()) {
        if (out instanceof Register r && r.getBaseRegister().equals(register.getBaseRegister())) return at;
      }
    }
    return null;
  }

  private static boolean immediate(Instruction ins, int operand, int value) {
    var parts = ins.getOpObjects(operand);
    return parts.length == 1 && parts[0] instanceof Scalar scalar && scalar.getUnsignedValue() == value;
  }

  private record Layout(String name, List<String> parameters, String comment)
      implements DartThreadCalls.Contract {
    Layout(String name, List<String> parameters) { this(name, parameters, null); }
    public boolean noReturn() { return false; }
    public String prototype(Program program) { return null; }
    public ghidra.program.model.data.DataType returnType() { return Undefined8DataType.dataType; }
  }

  private static int storeDestOperand(Instruction at) {
    return switch (at.getMnemonicString()) {
      case "stp" -> 2;
      case "str", "stur" -> 1;
      case "MOV" -> 0;
      default -> -1;
    };
  }

  private static Register operandRegister(Instruction at, int opIndex) {
    var reg = at.getRegister(opIndex);
    if (reg != null) return reg;
    var objs = at.getOpObjects(opIndex);
    return objs.length == 1 && objs[0] instanceof Register r ? r : null;
  }

  private static boolean isEightByteImmediateStore(Instruction at) {
    var objs = at.getOpObjects(1);
    if (objs.length != 1 || !(objs[0] instanceof Scalar)) return false;
    for (var op : at.getPcode()) {
      if (op.getOpcode() == ghidra.program.model.pcode.PcodeOp.STORE
          && op.getInput(2).getSize() == 8) return true;
    }
    return false;
  }

  private Long spStoreOffset(Instruction at, int dest) {
    Register base = null;
    long offset = 0;
    for (var part : at.getOpObjects(dest)) {
      if (part instanceof Register reg) {
        if (base != null) return null;
        base = reg;
      } else if (part instanceof Scalar scalar) offset = scalar.getSignedValue();
    }
    return sp.equals(base) ? offset : null;
  }

  private static final int STORE_NONE = -1;
  private static final int STORE_UNKNOWN = -2;
  private static final int STORE_INVALID = -3;

  private record SlotOrigin(Register base, long displacement) {}

  private SlotOrigin loadOrigin(Instruction at, Register dst) {
    if (dst == null || dst.getMinimumByteSize() != 8 || !dst.equals(at.getRegister(0))) return null;
    boolean arm = DartTarget.of(program) == DartTarget.ARM64;
    String mnem = at.getMnemonicString();
    if (arm ? (!"ldr".equals(mnem) && !"ldur".equals(mnem)) : !"MOV".equals(mnem)) return null;
    var fp = program.getRegister(arm ? "FP" : "RBP");
    var pp = program.getRegister("PP");
    Register base = null;
    long disp = 0;
    for (var part : at.getOpObjects(1)) {
      if (part instanceof Register r) {
        if (base != null) return null;
        base = r;
      } else if (part instanceof Scalar s) {
        disp = s.getSignedValue();
      } else {
        return null;
      }
    }
    if (base == null || (!base.equals(fp) && !base.equals(pp))) return null;
    // Reject writeback loads that also modify the base register.
    for (var out : at.getResultObjects()) {
      if (out instanceof Register r && r.getBaseRegister().equals(base)) return null;
    }
    return new SlotOrigin(base, disp);
  }

  private boolean clobbersOrigin(Instruction at, SlotOrigin origin) {
    for (var out : at.getResultObjects()) {
      if (out instanceof Register r && r.getBaseRegister().equals(origin.base())) return true;
    }
    if (origin.base().equals(program.getRegister("PP"))) return false;
    int dest = storeDestOperand(at);
    if (dest < 0) {
      for (var op : at.getPcode()) {
        if (op.getOpcode() == ghidra.program.model.pcode.PcodeOp.STORE) return true;
      }
      return false;
    }
    if (at.getRegister(dest) != null) return false;
    Long spOff = spStoreOffset(at, dest);
    if (spOff != null && spOff >= 0) return false;
    Register base = null;
    long disp = 0;
    for (var part : at.getOpObjects(dest)) {
      if (part instanceof Register r) {
        if (base != null) return true;
        base = r;
      } else if (part instanceof Scalar s) {
        disp = s.getSignedValue();
      } else {
        return true;
      }
    }
    if (!origin.base().equals(base)) return true;
    int width = dest == 2 ? 16 : 8;
    return disp < origin.displacement() + 8 && origin.displacement() < disp + width;
  }

  // Record 8-byte outgoing stack stores [SP + slot*8] into `slots`.
  // When expectedReceiverSlot >= 0, verifies that slot holds `receiver` (or
  // captures the stored register into `capturedReceiver[0]` when `receiver == null`).
  // Otherwise returns the slot index where `receiver` was stored (or STORE_NONE).
  private int recordStackStore(Instruction at, java.util.BitSet slots, int maxWords,
      Register receiver, int expectedReceiverSlot) {
    return recordStackStore(at, slots, maxWords, receiver, expectedReceiverSlot, null);
  }

  private int recordStackStore(Instruction at, java.util.BitSet slots, int maxWords,
      Register receiver, int expectedReceiverSlot, Register[] capturedReceiver) {
    int dest = storeDestOperand(at);
    if (dest < 0) {
      for (var op : at.getPcode()) {
        if (op.getOpcode() == ghidra.program.model.pcode.PcodeOp.STORE) return STORE_UNKNOWN;
      }
      return STORE_NONE;
    }
    if (at.getRegister(dest) != null) return STORE_NONE;
    Long offset = spStoreOffset(at, dest);
    if (offset == null) return STORE_NONE;
    if (offset < 0 || offset % 8 != 0 || offset >= maxWords * 8L) return STORE_INVALID;
    int count = dest == 2 ? 2 : 1;
    int foundReceiverSlot = STORE_NONE;
    for (int j = 0; j < count; j++) {
      var reg = operandRegister(at, dest == 0 ? 1 : j);
      int slot = (int) (offset / 8) + j;
      if (slot >= maxWords || slots.get(slot)) return STORE_INVALID;
      if (reg != null) {
        if (reg.getMinimumByteSize() != 8) return STORE_INVALID;
        if (expectedReceiverSlot >= 0) {
          if (slot == expectedReceiverSlot) {
            if (receiver != null) {
              if (!receiver.equals(reg)) return STORE_INVALID;
            } else if (capturedReceiver != null) {
              capturedReceiver[0] = reg;
            }
          }
        } else if (receiver != null && receiver.equals(reg) && foundReceiverSlot == STORE_NONE) {
          foundReceiverSlot = slot;
        }
      } else if (dest == 0 && isEightByteImmediateStore(at)) {
        if (expectedReceiverSlot >= 0 && slot == expectedReceiverSlot
            && (receiver != null || capturedReceiver != null)) {
          return STORE_INVALID;
        }
      } else {
        return STORE_INVALID;
      }
      slots.set(slot);
    }
    return foundReceiverSlot;
  }

  // Inspect stores before the decompiler deletes unused outgoing slots.
  private boolean stores(Function caller, Instruction at, int words, DispatchHeader dispatch,
      Register receiver, int receiverSlot) {
    if (words == 0) return true;
    var anchor = dispatch == null ? null : dispatch.anchor();
    var slots = new java.util.BitSet();
    boolean sawHeader = anchor == null;
    SlotOrigin receiverOrigin = null;
    Register pendingOriginReg = null;
    int limit = Math.max(BLOCK_LIMIT, words * 4);
    for (int i = 0; i < limit; i++) {
      at = previousStep(caller, at, dispatch);
      if (at == null) return false;
      boolean readsHeader = anchor != null && at.getAddress().equals(anchor.getAddress());
      if (receiverOrigin != null && clobbersOrigin(at, receiverOrigin)) return false;
      for (var out : at.getResultObjects()) {
        if (!(out instanceof Register reg)) continue;
        if (reg.getBaseRegister().equals(sp)) return false;
        if (pendingOriginReg != null && reg.getBaseRegister().equals(pendingOriginReg)) {
          var origin = loadOrigin(at, pendingOriginReg);
          if (receiverOrigin != null && receiverOrigin.equals(origin)) {
            pendingOriginReg = null;
            receiverOrigin = null;
          } else if (pendingOriginReg.equals(at.getRegister(0))
              && List.of("mov", "MOV").contains(at.getMnemonicString())
              && at.getRegister(1) != null && at.getRegister(1).getMinimumByteSize() == 8) {
            pendingOriginReg = at.getRegister(1);
          } else {
            return false;
          }
          continue;
        }
        if (receiver == null || !reg.getBaseRegister().equals(receiver)) continue;
        if (sawHeader == slots.get(receiverSlot) && !(readsHeader && slots.get(receiverSlot))) continue;
        // A closure can be copied into x0/RAX or reloaded from the same frame/pool
        // slot after its stack argument slot was written via a scratch register.
        if (anchor != null) return false;
        if (receiver.equals(at.getRegister(0))
            && List.of("mov", "MOV").contains(at.getMnemonicString())
            && at.getRegister(1) != null && at.getRegister(1).getMinimumByteSize() == 8) {
          receiver = at.getRegister(1);
        } else if (!slots.get(receiverSlot)) {
          var origin = loadOrigin(at, receiver);
          if (origin == null) return false;
          receiverOrigin = origin;
          receiver = null;
        } else {
          return false;
        }
      }
      sawHeader |= readsHeader;
      if (slots.cardinality() == words && sawHeader && pendingOriginReg == null) return true;
      if (slots.cardinality() < words) {
        // Unknown stores (including narrow writes) can invalidate an older
        // outgoing word. Do not look through them to find a better match.
        Register[] captured = receiver == null && receiverOrigin != null ? new Register[1] : null;
        int status = recordStackStore(at, slots, words, receiver, receiverSlot, captured);
        if (status == STORE_UNKNOWN || status == STORE_INVALID) return false;
        if (captured != null && captured[0] != null) pendingOriginReg = captured[0];
        if (slots.cardinality() == words && sawHeader && pendingOriginReg == null) return true;
      }
    }
    return false;
  }

  private Instruction previousStep(Function caller, Instruction at, DispatchHeader dispatch) {
    if (dispatch != null && dispatch.smiJoin() != null && dispatch.smiStart() != null
        && at.getAddress().equals(dispatch.smiJoin().getAddress())) {
      return previous(caller, dispatch.smiStart());
    }
    return previous(caller, at);
  }

  private Instruction previous(Function caller, Instruction at) {
    for (var ref : program.getReferenceManager().getReferencesTo(at.getAddress())) {
      if (ref.getReferenceType().isFlow()) return null;
    }
    var prev = at.getPrevious();
    return prev != null && prev.getFlowType().isFallthrough()
        && at.getAddress().equals(prev.getFallThrough()) && caller.getBody().contains(prev.getAddress())
        ? prev : null;
  }
}
