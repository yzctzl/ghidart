/**
 * Expose a proved RuntimeStub's stack side effects to the calling function.
 *
 * A normal prototype cannot express its argc-dependent stack return slot. The
 * official callfixup interface instead reuses the stub's decoded instructions,
 * including its native CALL and register effects. Only the final RET is omitted.
 * This is a decompiler view: bytes, disassembly, function ranges and debugger
 * registers remain unchanged. Control flow or incomplete bodies reject inlining.
 */
package ghidart.analysis;

import ghidra.app.plugin.processors.sleigh.SleighLanguage;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.lang.InjectContext;
import ghidra.program.model.lang.InjectPayload;
import ghidra.program.model.lang.InjectPayloadCallfixup;
import ghidra.program.model.lang.PcodeInjectLibrary;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import ghidra.util.exception.NotFoundException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.TreeMap;

/** Uses the official decoder instead of maintaining a handwritten stub summary. */
public final class DartPcodeInjectLibrary extends PcodeInjectLibrary {
  public static final String RUNTIME_STUB = "dart_runtime_stub";
  public static final String FRAME_EFFECT = "dart_caller_frame_effect";

  public DartPcodeInjectLibrary(SleighLanguage language) {
    super(language);
  }

  private DartPcodeInjectLibrary(DartPcodeInjectLibrary source) { super(source); }

  @Override
  public PcodeInjectLibrary clone() { return new DartPcodeInjectLibrary(this); }

  @Override
  public InjectPayload allocateInject(String source, String name, int type) {
    if (type == InjectPayload.CALLOTHERFIXUP_TYPE && "dart_pool_value".equals(name)) {
      return new PoolValue(source);
    }
    if (type == InjectPayload.CALLOTHERFIXUP_TYPE && "dart_bool_const".equals(name)) {
      return new BoolConst(source);
    }
    if (type == InjectPayload.CALLOTHERFIXUP_TYPE && "dart_barrier_mask".equals(name)) {
      return new BarrierMask(source);
    }
    if (type == InjectPayload.CALLOTHERFIXUP_TYPE
        && ("dart_cframe_save_fp".equals(name) || "dart_cframe_save_lr".equals(name))) {
      return new CFrameSave(source);
    }
    if (type == InjectPayload.CALLOTHERFIXUP_TYPE && "dart_cframe_align".equals(name)) {
      return new CFrameAlign(source);
    }
    if (type == InjectPayload.CALLOTHERFIXUP_TYPE && "dart_cframe_restore".equals(name)) {
      return new CFrameRestore(source);
    }
    if (type == InjectPayload.CALLOTHERFIXUP_TYPE && "dart_stack_ptr".equals(name)) {
      return new StackPtr(source);
    }
    if (type == InjectPayload.CALLOTHERFIXUP_TYPE && "dart_try_edge".equals(name)) {
      long base = uniqueBase;
      uniqueBase += 32;
      return new TryEdge(source, base);
    }
    if (type == InjectPayload.CALLFIXUP_TYPE && FRAME_EFFECT.equals(name)) {
      long base = uniqueBase;
      uniqueBase += 32;
      return new CallerFrame(source, base);
    }
    if (type != InjectPayload.CALLFIXUP_TYPE || !RUNTIME_STUB.equals(name)) {
      return super.allocateInject(source, name, type);
    }
    long base = uniqueBase;
    uniqueBase += RuntimeStub.TEMPORARY_CAPACITY;
    return new RuntimeStub(source, base);
  }

  /** The decoder markers are identities for all machine-only consumers. */
  static boolean isPoolIdentity(Program program, PcodeOp op) {
    if (op.getOpcode() != PcodeOp.CALLOTHER || op.getNumInputs() < 1) {
      return false;
    }
    String name = program.getLanguage().getUserDefinedOpName((int) op.getInput(0).getOffset());
    if ("dart_try_edge".equals(name) && op.getNumInputs() == 1 && op.getOutput() == null) {
      return true;
    }
    if (op.getNumInputs() < 2 || op.getOutput() == null) {
      return false;
    }
    return ("dart_pool_value".equals(name) && op.getNumInputs() == 2
            && op.getOutput().equals(op.getInput(1)))
        || ("dart_bool_const".equals(name) && op.getNumInputs() == 2
            && op.getOutput().equals(op.getInput(1)))
        || ("dart_barrier_mask".equals(name) && op.getNumInputs() == 2)
        || ("dart_cframe_align".equals(name) && op.getNumInputs() == 2)
        || ("dart_stack_ptr".equals(name) && op.getNumInputs() == 2)
        || (("dart_cframe_save_fp".equals(name) || "dart_cframe_save_lr".equals(name)
            || "dart_cframe_restore".equals(name)) && op.getNumInputs() == 3);
  }

  private static int userOpIndex(Program program, String name) {
    var language = program.getLanguage();
    for (int i = 0; i < language.getNumberOfUserDefinedOpNames(); i++) {
      if (name.equals(language.getUserDefinedOpName(i))) return i;
    }
    return -1;
  }

  @Override
  public ghidra.program.model.lang.ConstantPool getConstantPool(Program program) {
    return new DartConstantPool(program);
  }

  private static final class PoolValue extends ghidra.program.model.lang.InjectPayloadCallother {
    PoolValue(String source) { super(source); }

    @Override
    public PcodeOp[] getPcode(Program program, InjectContext context) {
      boolean floatLoad = isFloatPoolLoad(program, context.baseAddr);
      var slot = DartConstantPool.reference(program, context.baseAddr, floatLoad);
      var output = context.output.getFirst();
      if (slot == null) return new PcodeOp[] {new PcodeOp(context.baseAddr, 0,
          PcodeOp.COPY, new Varnode[] {context.inputlist.getFirst()}, output)};
      var constants = program.getAddressFactory().getConstantSpace();
      return new PcodeOp[] {new PcodeOp(context.baseAddr, 0, PcodeOp.CPOOLREF,
          new Varnode[] {new Varnode(constants.getAddress(0), 8),
              new Varnode(constants.getAddress(slot), 8)}, output)};
    }

    private static boolean isFloatPoolLoad(Program program, ghidra.program.model.address.Address addr) {
      var ins = program.getListing().getInstructionAt(addr);
      if (ins == null) return false;
      String mnemonic = ins.getMnemonicString();
      if ("MOVSD".equalsIgnoreCase(mnemonic)) return true;
      if ("ldr".equalsIgnoreCase(mnemonic) && ins.getNumOperands() > 0) {
        var objs = ins.getOpObjects(0);
        if (objs.length == 1 && objs[0] instanceof ghidra.program.model.lang.Register reg) {
          String rn = reg.getName();
          return rn.length() >= 2 && rn.charAt(0) == 'd' && Character.isDigit(rn.charAt(1));
        }
      }
      return false;
    }
  }

  private static final class BoolConst extends ghidra.program.model.lang.InjectPayloadCallother {
    BoolConst(String source) { super(source); }

    @Override
    public PcodeOp[] getPcode(Program program, InjectContext context) {
      Boolean value = DartConstantPool.arm64BoolConstant(program, context.baseAddr);
      var output = context.output.getFirst();
      if (value == null) {
        return new PcodeOp[] {new PcodeOp(context.baseAddr, 0, PcodeOp.COPY,
            new Varnode[] {context.inputlist.getFirst()}, output)};
      }
      var constants = program.getAddressFactory().getConstantSpace();
      long key = value ? DartConstantPool.BOOL_TRUE_KEY : DartConstantPool.BOOL_FALSE_KEY;
      return new PcodeOp[] {new PcodeOp(context.baseAddr, 0, PcodeOp.CPOOLREF,
          new Varnode[] {new Varnode(constants.getAddress(0), 8),
              new Varnode(constants.getAddress(key), 8)}, output)};
    }
  }

  /** Expose the Dart VM invariant that write_barrier_mask only tests low tag bits
   * (<= 0x3f) at proved x64 StoreBarrier sites. This lets Ghidra's dead-bit
   * analysis discard stale upper bytes of R11 after MOV R11B; SHR R11D, 2.
   */
  private static final class BarrierMask extends ghidra.program.model.lang.InjectPayloadCallother {
    BarrierMask(String source) { super(source); }

    @Override
    public PcodeOp[] getPcode(Program program, InjectContext context) {
      var input = context.inputlist.getFirst();
      var output = context.output.getFirst();
      if (!DartX64Helpers.isBarrierMask(program, context.baseAddr)) {
        return new PcodeOp[] {new PcodeOp(context.baseAddr, 0, PcodeOp.COPY,
            new Varnode[] {input}, output)};
      }
      var constants = program.getAddressFactory().getConstantSpace();
      return new PcodeOp[] {new PcodeOp(context.baseAddr, 0, PcodeOp.INT_AND,
          new Varnode[] {input, new Varnode(constants.getAddress(0x3f), 4)}, output)};
    }
  }

  private static final class CFrameSave extends ghidra.program.model.lang.InjectPayloadCallother {
    CFrameSave(String source) { super(source); }

    @Override
    public PcodeOp[] getPcode(Program program, InjectContext context) {
      var src = DartLeafCalls.isProvedEnter(program, context.baseAddr)
          ? context.inputlist.get(0) : context.inputlist.get(1);
      return new PcodeOp[] {new PcodeOp(context.baseAddr, 0, PcodeOp.COPY,
          new Varnode[] {src}, context.output.getFirst())};
    }
  }

  /** At a proved Dart EnterCFrame..LeaveCFrame transition, 16-byte stack alignment
   * ({@code and sp, -0x10}) reserves at most 16 bytes below the saved FP/LR frame and
   * is unconditionally discarded by {@code mov sp, fp} right after the C leaf call.
   * Keeping it affine ({@code sp - 16}) prevents the decompiler from losing FP/SP
   * tracking and erasing function parameters. Outside a proved bracket, emit the
   * exact hardware bitwise AND.
   */
  private static final class CFrameAlign extends ghidra.program.model.lang.InjectPayloadCallother {
    CFrameAlign(String source) { super(source); }

    @Override
    public PcodeOp[] getPcode(Program program, InjectContext context) {
      var input = context.inputlist.getFirst();
      var output = context.output.getFirst();
      var constants = program.getAddressFactory().getConstantSpace();
      if (DartLeafCalls.isProvedAlign(program, context.baseAddr)) {
        return new PcodeOp[] {new PcodeOp(context.baseAddr, 0, PcodeOp.INT_SUB,
            new Varnode[] {input, new Varnode(constants.getAddress(16), 8)}, output)};
      }
      return new PcodeOp[] {new PcodeOp(context.baseAddr, 0, PcodeOp.INT_AND,
          new Varnode[] {input, new Varnode(constants.getAddress(0xfffffffffffffff0L), 8)}, output)};
    }
  }

  private static final class CFrameRestore extends ghidra.program.model.lang.InjectPayloadCallother {
    CFrameRestore(String source) { super(source); }

    @Override
    public PcodeOp[] getPcode(Program program, InjectContext context) {
      var src = DartLeafCalls.isProvedLeave(program, context.baseAddr)
          ? context.inputlist.get(1) : context.inputlist.get(0);
      return new PcodeOp[] {new PcodeOp(context.baseAddr, 0, PcodeOp.COPY,
          new Varnode[] {src}, context.output.getFirst())};
    }
  }

  /** At a proved Dart stack-overflow check (`cmp VMSP/RSP, THR->stack_limit; b.ls/JBE slow`),
   * abstract the stack pointer via a zero-input `dart_current_sp()` userop so Ghidra never
   * takes `&Stack[0x0]` (fabricating a phantom 1-byte stack parameter on frameless ARM64
   * functions) or `&Stack[-frameSize]` (spurious address-tying of frame locals). Outside a
   * proved stack check, emit exact hardware COPY.
   */
  private static final class StackPtr extends ghidra.program.model.lang.InjectPayloadCallother {
    StackPtr(String source) { super(source); }

    @Override
    public PcodeOp[] getPcode(Program program, InjectContext context) {
      var input = context.inputlist.getFirst();
      var output = context.output.getFirst();
      boolean proved = switch (ghidart.target.DartTarget.of(program)) {
        case ARM64 -> DartArm64Helpers.isProvedStackLimitCompare(program, context.baseAddr);
        case X64 -> DartX64Helpers.isProvedStackLimitCompare(program, context.baseAddr);
      };
      if (!proved) {
        return new PcodeOp[] {new PcodeOp(context.baseAddr, 0, PcodeOp.COPY,
            new Varnode[] {input}, output)};
      }
      int userop = userOpIndex(program, "dart_current_sp");
      if (userop < 0) {
        return new PcodeOp[] {new PcodeOp(context.baseAddr, 0, PcodeOp.COPY,
            new Varnode[] {input}, output)};
      }
      var constants = program.getAddressFactory().getConstantSpace();
      return new PcodeOp[] {new PcodeOp(context.baseAddr, 0, PcodeOp.CALLOTHER,
          new Varnode[] {new Varnode(constants.getAddress(userop), 4)}, output)};
    }
  }

  /** At a proved Dart try-protected call site (from PcDescriptors + ExceptionHandlers),
   * expose the conditional exception transfer to its catch handler while supplying
   * kExceptionObjectReg and kStackTraceObjectReg on the exception edge. Uses a
   * constant-target BRANCHIND so Ghidra's FlowInfo::generateOps traces the catch
   * block via recoverJumpTables and RuleSwitchSingle collapses it silently into a
   * direct BRANCH with zero warnings. Outside a proved try site, emits a dead no-op.
   */
  private static final class TryEdge extends ghidra.program.model.lang.InjectPayloadCallother {
    private final long temporaryBase;

    TryEdge(String source, long temporaryBase) {
      super(source);
      this.temporaryBase = temporaryBase;
    }

    @Override
    public PcodeOp[] getPcode(Program program, InjectContext context) {
      var constants = program.getAddressFactory().getConstantSpace();
      var unique = program.getAddressFactory().getUniqueSpace();
      var noop = new PcodeOp[] {new PcodeOp(context.baseAddr, 0, PcodeOp.COPY,
          new Varnode[] {new Varnode(constants.getAddress(0), 1)},
          new Varnode(unique.getAddress(temporaryBase), 1))};
      var handler = DartExceptionEdges.handlerForCall(program, context.baseAddr);
      if (handler == null) return noop;
      var ins = program.getListing().getInstructionAt(context.baseAddr);
      if (ins == null) return noop;
      // Respect instruction fallthrough overrides (e.g. x64 SuspendStub calls
      // that resume past their 5-byte epilogue) so CBRANCH always targets an
      // address FlowInfo actually visited.
      var fallThru = ins.getFallThrough();
      var owner = program.getFunctionManager().getFunctionContaining(context.baseAddr);
      if (fallThru == null || owner == null || !owner.getBody().contains(fallThru)
          || program.getListing().getInstructionAt(fallThru) == null) {
        return noop;
      }
      int thrownOp = userOpIndex(program, "dart_exception_thrown");
      int excOp = userOpIndex(program, "dart_caught_exception");
      int stOp = userOpIndex(program, "dart_caught_stack_trace");
      if (thrownOp < 0 || excOp < 0 || stOp < 0) return noop;
      var target = ghidart.target.DartTarget.of(program);
      var excReg = program.getRegister(target.exceptionRegister());
      var stReg = program.getRegister(target.stackTraceRegister());
      if (excReg == null || stReg == null) return noop;
      var cond = new Varnode(unique.getAddress(temporaryBase), 1);
      var normal = new Varnode(unique.getAddress(temporaryBase + 1), 1);
      return new PcodeOp[] {
          new PcodeOp(context.baseAddr, 0, PcodeOp.CALLOTHER,
              new Varnode[] {new Varnode(constants.getAddress(thrownOp), 4)}, cond),
          new PcodeOp(context.baseAddr, 1, PcodeOp.BOOL_NEGATE,
              new Varnode[] {cond}, normal),
          new PcodeOp(context.baseAddr, 2, PcodeOp.CBRANCH,
              new Varnode[] {new Varnode(fallThru, 8), normal}),
          new PcodeOp(context.baseAddr, 3, PcodeOp.CALLOTHER,
              new Varnode[] {new Varnode(constants.getAddress(excOp), 4)},
              new Varnode(excReg.getAddress(), 8)),
          new PcodeOp(context.baseAddr, 4, PcodeOp.CALLOTHER,
              new Varnode[] {new Varnode(constants.getAddress(stOp), 4)},
              new Varnode(stReg.getAddress(), 8)),
          new PcodeOp(context.baseAddr, 5, PcodeOp.BRANCHIND,
              new Varnode[] {new Varnode(constants.getAddress(handler.getOffset()), 8)})
      };
    }
  }

  /** A normal call prototype cannot describe a write below the caller's FP.
   * Keep the original CALL (the official recursion guard prevents reinjection),
   * then invalidate just the machine-proved slot. On x64, SuspendStubs resume
   * past their 5-byte suspend epilogue (kResumePcDistance = 5).
   */
  private static final class CallerFrame extends InjectPayloadCallfixup {
    private final long temporaryBase;

    CallerFrame(String source, long temporaryBase) {
      super(source);
      this.temporaryBase = temporaryBase;
    }

    @Override public boolean isFallThru() { return true; }

    @Override
    public PcodeOp[] getPcode(Program program, InjectContext context) {
      var call = new PcodeOp(context.baseAddr, 0, PcodeOp.CALL,
          new Varnode[] {new Varnode(context.callAddr, 8)});
      var function = program.getFunctionManager().getFunctionAt(context.callAddr);
      Long slot = function == null ? null : DartThreadCalls.frameSlot(program, function);
      if (slot == null) return new PcodeOp[] {call};
      var constants = program.getAddressFactory().getConstantSpace();
      var unique = program.getAddressFactory().getUniqueSpace();
      var address = new Varnode(unique.getAddress(temporaryBase), 8);
      var value = new Varnode(unique.getAddress(temporaryBase + 8), 8);
      int userop = userOpIndex(program, "dart_frame_slot_after_call");
      if (userop < 0) throw new IllegalStateException("Missing caller-frame observation operation");
      var fp = program.getRegister("FP");
      if (fp == null) fp = program.getRegister("RBP");
      return new PcodeOp[] {call,
          new PcodeOp(context.baseAddr, 1, PcodeOp.INT_ADD, new Varnode[] {
              new Varnode(fp.getAddress(), 8),
              new Varnode(constants.getAddress(slot), 8)}, address),
          new PcodeOp(context.baseAddr, 2, PcodeOp.CALLOTHER, new Varnode[] {
              new Varnode(constants.getAddress(userop), 4), address}, value),
          new PcodeOp(context.baseAddr, 3, PcodeOp.STORE, new Varnode[] {
              new Varnode(constants.getAddress(program.getAddressFactory().getDefaultAddressSpace().getSpaceID()), 4),
              address, value})};
    }
  }

  private static final class RuntimeStub extends InjectPayloadCallfixup {
    // A bounded allocation in the official injection namespace, shared by
    // instances of this one snippet. Reject oversized bodies, never collide.
    static final long TEMPORARY_CAPACITY = 1 << 16;
    private final long temporaryBase;

    RuntimeStub(String source, long temporaryBase) {
      super(source);
      this.temporaryBase = temporaryBase;
    }

    @Override
    public boolean isFallThru() {
      return true;
    }

    @Override
    public PcodeOp[] getPcode(Program program, InjectContext context) throws NotFoundException {
      var function = program.getFunctionManager().getFunctionAt(context.callAddr);
      var body = function == null ? List.<Instruction>of()
          : DartRuntimeCalls.linearRuntimeBody(program, function);
      var caller = program.getFunctionManager().getFunctionContaining(context.baseAddr);
      if (caller == null
          || !DartRuntimeCalls.hasNativeOverride(program, caller, context.baseAddr)) {
        // A callfixup is attached to the callee, but preparation is per caller.
        // The official recursion guard cancels this fixup on the original CALL.
        return new PcodeOp[] {new PcodeOp(context.baseAddr, 0, PcodeOp.CALL,
            new Varnode[] {new Varnode(context.callAddr, 8)})};
      }
      if (body.isEmpty()) {
        throw new NotFoundException("Prepared RuntimeStub body changed; rerun ABI analysis");
      }
      var result = new ArrayList<PcodeOp>();
      long base = temporaryBase;
      for (var instruction : body.subList(0, body.size() - 1)) {
        var ranges = new AddressSet();
        for (var op : instruction.getPcode()) {
          var nodes = new ArrayList<>(Arrays.asList(op.getInputs()));
          if (op.getOutput() != null) {
            nodes.add(op.getOutput());
          }
          for (var node : nodes) {
            if (node.isUnique()) {
              ranges.add(node.getAddress(), node.getAddress().add(node.getSize() - 1));
            }
          }
        }
        var translations = new TreeMap<Long, Long>();
        for (var range : ranges) {
          translations.put(range.getMinAddress().getOffset(), base);
          base += (range.getLength() + 15) & ~15L;
        }
        if (base > temporaryBase + TEMPORARY_CAPACITY) {
          throw new NotFoundException("RuntimeStub exceeds its temporary allocation");
        }
        for (var op : instruction.getPcode()) {
          var inputs = op.getInputs().clone();
          for (int i = 0; i < inputs.length; i++) {
            inputs[i] = temporary(program, inputs[i], translations);
          }
          Varnode output = op.getOutput() == null ? null
              : temporary(program, op.getOutput(), translations);
          result.add(new PcodeOp(context.baseAddr, result.size(), op.getOpcode(), inputs, output));
        }
      }
      return result.toArray(PcodeOp[]::new);
    }

    private Varnode temporary(Program program, Varnode node,
        TreeMap<Long, Long> translations) {
      if (!node.isUnique()) {
        return node;
      }
      var mapping = translations.floorEntry(node.getOffset());
      return new Varnode(program.getAddressFactory().getUniqueSpace()
          .getAddress(mapping.getValue() + node.getOffset() - mapping.getKey()), node.getSize());
    }
  }
}
