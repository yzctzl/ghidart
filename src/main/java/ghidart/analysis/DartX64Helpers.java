package ghidart.analysis;

import ghidart.target.DartTarget;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.scalar.Scalar;
import java.util.HashMap;
import java.util.Map;
import java.util.Set;

/** x64 SDK call contracts from Code identities or machine-only slow paths. */
final class DartX64Helpers implements DartThreadCalls.Helpers {
  private final Map<Address, DartThreadCalls.Contract> targets = new HashMap<>();

  DartX64Helpers(Program program, Map<Address, DartStubContracts.Role> roles) {
    for (var entry : roles.entrySet()) {
      var target = entry.getKey();
      var role = entry.getValue();
      if (role == DartStubContracts.Role.STATIC_INIT
          && !pushesField(program.getFunctionManager().getFunctionAt(target))) continue;
      targets.put(target, DartStubContracts.fixed(DartTarget.X64, role));
    }
  }

  private static final DartThreadCalls.Contract STACK_CHECK =
      DartStubContracts.fixed(DartTarget.X64, DartStubContracts.Role.GUARD_FPU);

  public boolean isSharedTail(Function tail) {
    return false;
  }

  // CheckStackOverflowInstr branches to a slow path that preserves live
  // inputs and rejoins the exact fallthrough of the original guard.
  public DartThreadCalls.Contract recognize(Function caller, Instruction call) {
    if (!is(call, "CALL")) return null;
    if (!call.getFlowType().isComputed() && call.getFlows().length == 1) {
      return targets.get(call.getFlows()[0]);
    }
    if (threadOffset(call, 0) < 0) return null;
    var resume = call.getNext();
    if (!is(resume, "JMP") || !resume.getAddress().equals(call.getFallThrough())
        || !caller.getBody().contains(resume.getAddress())) return null;
    var refs = call.getProgram().getReferenceManager().getReferencesTo(call.getAddress());
    if (!refs.hasNext() || call.getFallFrom() != null) return null;
    var listing = caller.getProgram().getListing();
    var branch = listing.getInstructionAt(refs.next().getFromAddress());
    if (refs.hasNext() || !is(branch, "JBE") || !caller.getBody().contains(branch.getAddress())
        || !branch.getFallThrough().equals(resume.getAddress(0))) return null;
    var cmp = branch.getPrevious();
    if (!is(cmp, "CMP") || !branch.getAddress().equals(cmp.getFallThrough())
        || !caller.getBody().contains(cmp.getAddress()) || threadOffset(cmp, 1) < 0
        || !caller.getProgram().getRegister("RSP").equals(cmp.getRegister(0))) return null;
    return STACK_CHECK;
  }

  // GenerateInit[Late]StaticFieldStub pushes the incoming Field. The
  // runtime variant first pushes a null result slot. Reject earlier ABIs
  // and register reuse unless we see the incoming RDX itself being saved.
  private static boolean pushesField(Function stub) {
    if (stub == null) return false;
    var program = stub.getProgram();
    var field = program.getRegister("RDX");
    var ins = program.getListing().getInstructionAt(stub.getEntryPoint());
    for (int i = 0; i < 16 && ins != null && stub.getBody().contains(ins.getAddress()); i++) {
      if (is(ins, "PUSH") && field.equals(ins.getRegister(0))) return true;
      if (!ins.getFlowType().isFallthrough() || ins.getFallThrough() == null) return false;
      for (var output : ins.getResultObjects()) {
        if (output instanceof Register reg && field.equals(reg.getBaseRegister())) return false;
      }
      ins = program.getListing().getInstructionAt(ins.getFallThrough());
    }
    return false;
  }

  // EmitDispatchTableCall loads the biased table into a temporary, then
  // calls [temp + cid * wordSize + selector]. SSA must agree on the slot.
  static boolean dispatch(Instruction call, String origin, Varnode address, Set<Varnode> classIds) {
    if (!is(call, "CALL")) return false;
    var load = call.getPrevious();
    if (!is(load, "MOV") || !call.getAddress().equals(load.getFallThrough())) return false;
    long offset = threadOffset(load, 1);
    if (offset < 0 || !("THR_TABLE:" + Long.toHexString(offset)).equals(origin)) return false;
    var operands = call.getOpObjects(0);
    return (operands.length == 3 || operands.length == 4)
        && operands[0].equals(load.getRegister(0)) && operands[1] instanceof Register
        && operands[2] instanceof Scalar scale && scale.getValue() == 8
        && indexedByClass(address, classIds, 0);
  }

  // Unlike ARM64's reserved GDT register, any Thread pointer could be the
  // base here. Follow the scaled SSA index back to a proved tag extraction.
  private static boolean indexedByClass(Varnode node, Set<Varnode> classIds, int depth) {
    if (depth >= 8 || node.getDef() == null) return false;
    var op = node.getDef();
    return switch (op.getOpcode()) {
      case PcodeOp.COPY, PcodeOp.CAST -> indexedByClass(op.getInput(0), classIds, depth + 1);
      case PcodeOp.INT_ADD, PcodeOp.PTRSUB ->
          indexedByClass(op.getInput(0), classIds, depth + 1)
              || indexedByClass(op.getInput(1), classIds, depth + 1);
      case PcodeOp.PTRADD -> scaledClass(op.getInput(1), op.getInput(2), classIds);
      case PcodeOp.INT_MULT -> scaledClass(op.getInput(0), op.getInput(1), classIds);
      default -> false;
    };
  }

  private static boolean scaledClass(Varnode index, Varnode scale, Set<Varnode> classIds) {
    if (!scale.isConstant() || scale.getOffset() != 8) return false;
    var op = index.getDef();
    if (op != null && op.getOpcode() == PcodeOp.INT_ZEXT) index = op.getInput(0);
    return classIds.contains(index);
  }

  static long threadOffset(Instruction ins, int operand) {
    var parts = ins.getOpObjects(operand);
    if (parts.length != 2 || !ins.getProgram().getRegister("THR").equals(parts[0])
        || !(parts[1] instanceof Scalar offset)) return -1;
    long bytes = offset.getSignedValue();
    return bytes > 0 && bytes % 8 == 0 ? bytes : -1;
  }

  private static boolean is(Instruction ins, String mnemonic) {
    return ins != null && mnemonic.equals(ins.getMnemonicString());
  }
}
