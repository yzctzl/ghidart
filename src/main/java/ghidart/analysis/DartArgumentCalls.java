package ghidart.analysis;

import ghidart.snapshot.DartArguments;
import ghidart.snapshot.DartObjectFacts;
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
      return closure != null ? closure : stackDispatch(caller, call, load);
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
    var layout = wordLayout(target, desc);
    if (layout == null && !desc.stack().isEmpty()) {
      pending.add(new Pending(caller, call, target, desc));
    }
    return layout;
  }

  private Layout wordLayout(Function target, DartArguments desc) {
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
    if (!readsInputs(target, missing)) return null;
    return new Layout(name, names);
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
      if (!analyzed.contains(site.target.getEntryPoint())) continue;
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
        || field.getSignedValue() < 0 || (field.getSignedValue() + 1) % 8 != 0) return null;
    var descriptor = previous(caller, load);
    if (descriptor == null || !args.equals(descriptor.getRegister(0))
        || !(arm ? "ldr" : "MOV").equals(descriptor.getMnemonicString())) return null;
    var desc = DartArguments.read(facts, descriptor.getAddress());
    if (desc == null || desc.stackReceiverSlot() < 0) return null;
    if (!stores(caller, descriptor, desc.stack().size(), null, base, desc.stackReceiverSlot())) return null;
    return stackLayout(desc, "closure");
  }

  private static Layout stackLayout(DartArguments desc, String receiver) {
    var names = new ArrayList<>(desc.stack());
    names.set(desc.stackReceiverSlot(), receiver);
    names.add(0, "descriptor");
    return new Layout("__dart_args_0", names);
  }

  // Follow the actual index of a GDT load. The post-call test checks the
  // boolean bit (pointer_tagging.h: word_size_log2 + 1), not a method name.
  private Layout stackDispatch(Function caller, Instruction call, Instruction load) {
    var test = call.getNext();
    if (test == null || !test.getAddress().equals(call.getFallThrough())) return null;
    if (program.getCompilerSpec().getCallingConvention("__dart_stack_args") == null) return null;
    int bits = facts.classIdBits();
    if (bits != 16 && bits != 20) return null;
    Register index;
    boolean booleanTest;
    switch (DartTarget.of(program)) {
      case ARM64 -> {
        booleanTest = List.of("tbz", "tbnz").contains(test.getMnemonicString())
            && program.getRegister("w0").equals(test.getRegister(0)) && immediate(test, 1, 4);
        if (!"ldr".equals(load.getMnemonicString()) || load.getRegister(0) == null
            || !load.getRegister(0).equals(call.getRegister(0))) return null;
        var mem = load.getOpObjects(1);
        if (mem.length != 3 || !program.getRegister("GDT").equals(mem[0])
            || !(mem[1] instanceof Register reg) || !(mem[2] instanceof Scalar scale)
            || scale.getValue() != 3) return null;
        index = reg;
      }
      case X64 -> {
        booleanTest = "TEST".equals(test.getMnemonicString())
            && program.getRegister("AL").equals(test.getRegister(0)) && immediate(test, 1, 16);
        if (dispatchOffset < 0 || !"dispatch_table".equals(DartX64Helpers.proveThreadRole(load, dispatchOffset))) return null;
        index = (Register) call.getOpObjects(0)[1];
        if (index.equals(load.getRegister(0))) return null;
      }
      default -> throw new AssertionError();
    }
    // EmitDispatchTableCall loads ARGS before indexing GDT. For a generic
    // all-stack call the type vector occupies one word above the receiver,
    // independent of the number of types it contains (dart_entry.h).
    var descriptor = definition(caller, load, args);
    if (descriptor != null && args.equals(descriptor.getRegister(0))
        && List.of("ldr", "MOV").contains(descriptor.getMnemonicString())) {
      var desc = DartArguments.read(facts, descriptor.getAddress());
      if (desc == null || !desc.hasTypeVector() || desc.stackReceiverSlot() < 0) return null;
      int receiverSlot = desc.stackReceiverSlot();
      if (!stackReceiver(caller, load, index, bits, desc.stack().size(), receiverSlot)) return null;
      return stackLayout(desc, "receiver");
    }
    if (!booleanTest || !stackReceiver(caller, load, index, bits, 2, 1)) return null;
    return new Layout("__dart_stack_args", List.of("argument", "receiver"));
  }

  // Track reaching definitions, so independent work can move across either
  // store. Both uses of the receiver must see the same register value.
  private boolean stackReceiver(Function caller, Instruction load, Register index, int bits,
      int words, int receiverSlot) {
    boolean arm = DartTarget.of(program) == DartTarget.ARM64;
    var at = load;
    if (arm) {
      at = definition(caller, at, index);
      // EmitDispatchTableCall adds selector_offset - kOriginElement.
      // AddImmediate can emit a move, subtraction, or addition.
      if (at == null || !List.of("mov", "sub", "add").contains(at.getMnemonicString())
          || at.getRegister(1) == null || !index.equals(at.getRegister(0))) return false;
      var offset = at.getNumOperands() > 2 ? at.getRegister(2) : null;
      if (offset != null) {
        var constant = definition(caller, at, offset);
        if (constant == null || !"mov".equals(constant.getMnemonicString())
            || constant.getScalar(1) == null) return false;
      }
      index = at.getRegister(1);
    }
    var shift = definition(caller, at, index);
    // The register allocator can copy the class ID to the dispatch ABI register.
    if (shift != null && (arm ? "mov" : "MOV").equals(shift.getMnemonicString())
        && shift.getRegister(1) != null && index.equals(shift.getRegister(0))) {
      shift = definition(caller, shift, shift.getRegister(1));
    }
    if (shift == null || !(arm ? "ubfx" : "SHR").equals(shift.getMnemonicString())
        || !immediate(shift, arm ? 2 : 1, Integer.SIZE - bits)) return false;
    if (arm) {
      if (!immediate(shift, 3, bits)) return false;
    } else if (shift.getRegister(0) == null
        || shift.getRegister(0).getMinimumByteSize() != Integer.BYTES) return false;
    var source = shift.getRegister(arm ? 1 : 0);
    if (source == null) return false;
    var header = definition(caller, shift, source);
    if (header == null || !(arm ? "ldur" : "MOV").equals(header.getMnemonicString())
        || !source.equals(header.getRegister(0))) return false;
    var mem = header.getOpObjects(1);
    if (mem.length != 2 || !(mem[0] instanceof Register receiver)
        || !(mem[1] instanceof Scalar offset) || offset.getSignedValue() != -1) return false;
    return stores(caller, load, words, header, receiver, receiverSlot);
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

  private record Layout(String name, List<String> parameters) implements DartThreadCalls.Contract {
    public boolean noReturn() { return false; }
    public String prototype(Program program) { return null; }
    public ghidra.program.model.data.DataType returnType() { return Undefined8DataType.dataType; }
  }

  // Inspect stores before the decompiler deletes unused outgoing slots.
  private boolean stores(Function caller, Instruction at, int words, Instruction header,
      Register receiver, int receiverSlot) {
    if (words == 0) return true;
    var slots = new java.util.BitSet();
    boolean sawHeader = header == null;
    for (int i = 0; i < BLOCK_LIMIT; i++) {
      at = previous(caller, at);
      if (at == null) return false;
      boolean readsHeader = header != null && at.getAddress().equals(header.getAddress());
      for (var out : at.getResultObjects()) {
        if (!(out instanceof Register reg)) continue;
        if (reg.getBaseRegister().equals(sp)) return false;
        if (receiver == null || !reg.getBaseRegister().equals(receiver)) continue;
        if (sawHeader == slots.get(receiverSlot) && !(readsHeader && slots.get(receiverSlot))) continue;
        // A closure can be copied into x0/RAX after its stack slot was written.
        if (header != null || !receiver.equals(at.getRegister(0))
            || !List.of("mov", "MOV").contains(at.getMnemonicString())
            || at.getRegister(1) == null || at.getRegister(1).getMinimumByteSize() != 8) return false;
        receiver = at.getRegister(1);
      }
      sawHeader |= readsHeader;
      int dest = switch (at.getMnemonicString()) {
        case "stp" -> 2;
        case "str", "stur" -> 1;
        case "MOV" -> 0;
        default -> -1;
      };
      // Unknown stores (including narrow writes) can invalidate an older
      // outgoing word. Do not look through them to find a better match.
      if (dest < 0) {
        for (var op : at.getPcode())
          if (op.getOpcode() == ghidra.program.model.pcode.PcodeOp.STORE) return false;
      } else if (at.getRegister(dest) == null) {
        Register base = null;
        long offset = 0;
        for (var part : at.getOpObjects(dest)) {
          if (part instanceof Register reg) {
            if (base != null) return false;
            base = reg;
          } else if (part instanceof Scalar scalar) offset = scalar.getSignedValue();
        }
        if (sp.equals(base)) {
          if (offset < 0 || offset % 8 != 0 || offset >= words * 8L) return false;
          int count = dest == 2 ? 2 : 1;
          for (int j = 0; j < count; j++) {
            var reg = at.getRegister(dest == 0 ? 1 : j);
            int slot = (int) (offset / 8) + j;
            if (reg == null || reg.getMinimumByteSize() != 8 || slot >= words || slots.get(slot)) return false;
            if (receiver != null && slot == receiverSlot && !receiver.equals(reg)) return false;
            slots.set(slot);
          }
        }
      }
      if (slots.cardinality() == words && sawHeader) return true;
    }
    return false;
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
