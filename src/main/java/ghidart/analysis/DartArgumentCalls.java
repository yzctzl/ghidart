package ghidart.analysis;

import ghidart.snapshot.DartArguments;
import ghidart.snapshot.DartObjectFacts;
import ghidart.target.DartTarget;
import ghidra.program.model.data.Undefined8DataType;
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
    if (call.getFlowType().isComputed()) return stackDispatch(caller, call);
    if (call.getFlows().length != 1) return null;
    var target = program.getFunctionManager().getFunctionAt(call.getFlows()[0]);
    if (target == null || target.isExternal() || target.hasNoReturn()
        || !DartAbiAnalyzer.automatic(target)) return null;
    var load = previous(caller, call);
    if (load == null || !args.equals(load.getRegister(0))
        || !List.of("ldr", "MOV").contains(load.getMnemonicString())) return null;
    var desc = DartArguments.read(facts, load.getAddress());
    if (desc == null || DartFunctionAnalyzer.incomplete(target)) return null;
    // A descriptor describes inputs only. Leave established non-word
    // results (including FP and void) to their own calling convention.
    var result = target.getReturn().getVariableStorage();
    if (!result.isUnassignedStorage() && !result.equals(DartTarget.wordResult(program))) return null;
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
    if (!written(caller, load, desc.stack().size(), missing)) return null;
    return new Layout(name, names);
  }

  // A dispatch can have unknown targets but a known argument area. Require
  // the receiver used for CID extraction in the higher slot, a second word
  // at the top, and a test of the returned boolean. Never add a target XREF.
  private Layout stackDispatch(Function caller, Instruction call) {
    var test = call.getNext();
    if (test == null || !test.getAddress().equals(call.getFallThrough())) return null;
    if (program.getCompilerSpec().getCallingConvention("__dart_stack_args") == null) return null;
    var load = previous(caller, call);
    if (load == null) return null;
    boolean match = switch (DartTarget.of(program)) {
      case ARM64 -> armPair(caller, call, load, test);
      case X64 -> x64Pair(caller, call, load, test);
    };
    return match ? new Layout("__dart_stack_args", List.of("argument", "receiver")) : null;
  }

  private boolean armPair(Function caller, Instruction call, Instruction load, Instruction test) {
    if (!List.of("tbz", "tbnz").contains(test.getMnemonicString())
        || !program.getRegister("w0").equals(test.getRegister(0)) || !immediate(test, 1, 4)
        || !"ldr".equals(load.getMnemonicString()) || load.getRegister(0) == null
        || !load.getRegister(0).equals(call.getRegister(0))) return false;
    var mem = load.getOpObjects(1);
    if (mem.length != 3 || !program.getRegister("GDT").equals(mem[0])
        || !(mem[1] instanceof Register index) || !(mem[2] instanceof Scalar scale)
        || scale.getValue() != 3) return false;
    var add = previous(caller, load);
    if (add == null || !"add".equals(add.getMnemonicString()) || !index.equals(add.getRegister(0))) return false;
    var store = previous(caller, add);
    if (store != null && "mov".equals(store.getMnemonicString()) && store.getScalar(1) != null
        && store.getRegister(0) != null && store.getRegister(0).equals(add.getRegister(2))) {
      if (store.getRegister(0).equals(add.getRegister(1))) return false;
      store = previous(caller, store);
    }
    if (store == null || !"stp".equals(store.getMnemonicString()) || !memory(store, 2, sp, 0)
        || store.getRegister(0) == null || store.getRegister(0).getMinimumByteSize() != 8) return false;
    var receiver = store.getRegister(1);
    if (receiver == null || receiver.equals(store.getRegister(0)) || receiver.getMinimumByteSize() != 8) return false;
    var cid = previous(caller, store);
    // The argument may have been materialized after the receiver's CID.
    for (int i = 0; i < 2 && cid != null && store.getRegister(0).equals(cid.getRegister(0))
        && List.of("ldr", "add").contains(cid.getMnemonicString()); i++) cid = previous(caller, cid);
    if (cid == null || receiver.equals(cid.getRegister(0)) || store.getRegister(0).equals(cid.getRegister(0))
        || !"ubfx".equals(cid.getMnemonicString()) || !immediate(cid, 2, 12)
        || !immediate(cid, 3, 20) || !cid.getRegister(0).equals(add.getRegister(1))) return false;
    var header = previous(caller, cid);
    return header != null && "ldur".equals(header.getMnemonicString())
        && header.getRegister(0).equals(cid.getRegister(1)) && memory(header, 1, receiver, -1);
  }

  private boolean x64Pair(Function caller, Instruction call, Instruction load, Instruction test) {
    if (dispatchOffset < 0 || !"TEST".equals(test.getMnemonicString())
        || !program.getRegister("AL").equals(test.getRegister(0)) || !immediate(test, 1, 16)
        || !"dispatch_table".equals(DartX64Helpers.proveThreadRole(load, dispatchOffset))) return false;
    var top = previous(caller, load);
    if (top == null || !"MOV".equals(top.getMnemonicString()) || !memory(top, 0, sp, 0)
        || top.getRegister(1) == null || top.getRegister(1).getMinimumByteSize() != 8) return false;
    var store = previous(caller, top);
    if (store != null && "MOV".equals(store.getMnemonicString())
        && top.getRegister(1).equals(store.getRegister(0))) store = previous(caller, store);
    if (store == null || !"MOV".equals(store.getMnemonicString()) || !memory(store, 0, sp, 8)
        || store.getRegister(1) == null || store.getRegister(1).getMinimumByteSize() != 8) return false;
    var shift = previous(caller, store);
    if (shift == null || !"SHR".equals(shift.getMnemonicString()) || !immediate(shift, 1, 12)
        || shift.getRegister(0) == null || store.getRegister(1).equals(shift.getRegister(0).getBaseRegister())
        || top.getRegister(1).equals(shift.getRegister(0).getBaseRegister())
        || shift.getRegister(0).getMinimumByteSize() != 4
        || !shift.getRegister(0).getBaseRegister().equals(call.getOpObjects(0)[1])) return false;
    var header = previous(caller, shift);
    return header != null && "MOV".equals(header.getMnemonicString())
        && shift.getRegister(0).equals(header.getRegister(0)) && memory(header, 1, store.getRegister(1), -1);
  }

  private static boolean immediate(Instruction ins, int operand, int value) {
    var parts = ins.getOpObjects(operand);
    return parts.length == 1 && parts[0] instanceof Scalar scalar && scalar.getUnsignedValue() == value;
  }

  private static boolean memory(Instruction ins, int operand, Register base, int offset) {
    var parts = ins.getOpObjects(operand);
    if (parts.length == 0 || !parts[0].equals(base)) return false;
    if (parts.length == 1) return offset == 0;
    return parts.length == 2 && parts[1] instanceof Scalar s && s.getSignedValue() == offset;
  }

  private record Layout(String name, List<String> parameters) implements DartThreadCalls.Contract {
    public boolean noReturn() { return false; }
    public String prototype(Program program) { return null; }
    public ghidra.program.model.data.DataType returnType() { return Undefined8DataType.dataType; }
  }

  // Do not cross a call, branch target or stack adjustment. A descriptor
  // alone cannot rule out unboxed values, pass-through registers or spills.
  private boolean written(Function caller, Instruction at, int words, HashSet<Register> missing) {
    var slots = new java.util.BitSet();
    for (int i = 0; i < 32; i++) {
      at = previous(caller, at);
      if (at == null) return false;
      for (var out : at.getResultObjects()) {
        if (!(out instanceof Register reg)) continue;
        if (reg.getBaseRegister().equals(sp)) return false;
        if (missing.contains(reg.getBaseRegister()) && !missing.remove(reg)) return false;
      }
      int dest = switch (at.getMnemonicString()) {
        case "stp" -> 2;
        case "str", "stur" -> 1;
        case "MOV" -> 0;
        default -> -1;
      };
      if (dest >= 0 && at.getRegister(dest) == null) {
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
            slots.set(slot);
          }
        }
      }
      if (slots.cardinality() == words && missing.isEmpty()) return true;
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
