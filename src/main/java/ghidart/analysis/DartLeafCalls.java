package ghidart.analysis;

import ghidart.target.DartTarget;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DoubleDataType;
import ghidra.program.model.data.Undefined8DataType;
import ghidra.program.model.data.UnsignedLongLongDataType;
import ghidra.program.model.data.VoidDataType;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.scalar.Scalar;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;

/**
 * Structurally proves inline Dart C-leaf transitions ({@code EnterCFrame .. CALL .. LeaveCFrame})
 * emitted for {@code CallLeafRuntime} (e.g. {@code dart:math} C calls, {@code MemoryCopy},
 * {@code DLRT_*}) and inline {@code dart:ffi} leaf calls across Dart 2.10–3.14+ on ARM64 and x64.
 *
 * <p>Single source of truth shared by:
 * <ul>
 *   <li>{@link DartPcodeInjectLibrary} ({@code dart_cframe_align}) so 16-byte stack alignment
 *       stays affine and never corrupts {@code FP}/{@code VMSP} tracking;</li>
 *   <li>{@link DartArm64Helpers} / {@link DartX64Helpers} to install C-ABI leaf call overrides;</li>
 *   <li>{@link DartThreadAnalyzer} to structurally prove {@code THR->vm_tag}.</li>
 * </ul>
 */
public final class DartLeafCalls {
  private static final int PRE_CALL_LIMIT = 24;
  private static final int POST_CALL_LIMIT = 16;
  private static final int POST_LEAVE_LIMIT = 16;
  private static final long K_DART_TAG_ID = 8L;

  private static final Set<String> ARM64_SAVED_SP_REGS =
      Set.of("x19", "x20", "x23", "x24", "x25");
  private static final List<String> ARM64_C_CPU =
      List.of("x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7");
  private static final List<String> ARM64_C_FP =
      List.of("d0", "d1", "d2", "d3", "d4", "d5", "d6", "d7");
  private static final List<String> X64_SYSV_CPU =
      List.of("RDI", "RSI", "RDX", "RCX", "R8", "R9");
  private static final List<String> X64_SYSV_FP =
      List.of("XMM0_Qa", "XMM1_Qa", "XMM2_Qa", "XMM3_Qa", "XMM4_Qa", "XMM5_Qa", "XMM6_Qa", "XMM7_Qa");
  private static final List<String> X64_WIN64_CPU =
      List.of("RCX", "RDX", "R8", "R9");
  private static final List<String> X64_WIN64_FP =
      List.of("XMM0_Qa", "XMM1_Qa", "XMM2_Qa", "XMM3_Qa");

  private DartLeafCalls() {}

  record Match(Instruction enter, Instruction align, Instruction call, Instruction leaveEnd,
      Long vmTagOffset, boolean win64ShadowSpace) {}

  /** Fast structural check used by {@link DartPcodeInjectLibrary} at {@code mov FP, VMSP} / {@code MOV RBP, RSP}. */
  public static boolean isProvedEnter(Program program, Address enterAddress) {
    if (program == null || enterAddress == null) return false;
    var enter = program.getListing().getInstructionAt(enterAddress);
    if (enter == null) return false;
    var next = straightLineNext(program, null, enter);
    for (int i = 0; i < 2 && next != null; i++) {
      if (isAlignInstruction(program, next)) {
        var match = matchFromAlign(program, next);
        return match != null && match.enter() != null
            && match.enter().getAddress().equals(enterAddress);
      }
      next = straightLineNext(program, null, next);
    }
    return false;
  }

  /** Fast structural check used by {@link DartPcodeInjectLibrary} at {@code and sp, -0x10}. */
  public static boolean isProvedAlign(Program program, Address alignAddress) {
    if (program == null || alignAddress == null) return false;
    var align = program.getListing().getInstructionAt(alignAddress);
    return align != null && matchFromAlign(program, align) != null;
  }

  /** Fast structural check used by {@link DartPcodeInjectLibrary} at {@code ldp/ldr FP} / {@code POP RBP}. */
  public static boolean isProvedLeave(Program program, Address leaveAddress) {
    if (program == null || leaveAddress == null) return false;
    var leave = program.getListing().getInstructionAt(leaveAddress);
    if (leave == null) return false;
    var cursor = straightLinePrev(program, null, leave);
    int callsSeen = 0;
    for (int i = 0; i < PRE_CALL_LIMIT + POST_CALL_LIMIT + 4 && cursor != null; i++) {
      if (isAlignInstruction(program, cursor)) {
        var match = matchFromAlign(program, cursor);
        return match != null && match.enter() != null
            && match.leaveEnd().getAddress().equals(leaveAddress);
      }
      if (cursor.getFlowType().isCall()) {
        if (++callsSeen > 1) return false;
      }
      cursor = straightLinePrev(program, null, cursor);
    }
    return false;
  }

  /** Structurally prove {@code THR->vm_tag} from a leaf-call store {@code [THR + off] = target}
   * paired with {@code [THR + off] = kDartTagId (8)} immediately after the C-leaf call. */
  static boolean isProvedVmTagStore(Program program, Instruction store, long offset) {
    if (program == null || store == null || offset < 0) return false;
    var cursor = store;
    for (int i = 0; i < PRE_CALL_LIMIT && cursor != null; i++) {
      if (isAlignInstruction(program, cursor)) {
        var match = matchFromAlign(program, cursor);
        return match != null && match.vmTagOffset() != null && match.vmTagOffset() == offset;
      }
      var prev = straightLinePrev(program, null, cursor);
      if (prev == null || prev.getFlowType().isCall()) break;
      cursor = prev;
    }
    return false;
  }

  /** Recognize an inline C-leaf call and synthesize its C-ABI call-site contract. */
  static DartThreadCalls.Contract recognize(Program program, Function caller, Instruction call) {
    if (program == null || caller == null || call == null
        || !call.getFlowType().isComputed() || !call.getFlowType().isCall()) return null;
    var match = matchFromCall(program, caller, call);
    if (match == null) return null;

    var target = DartTarget.of(program);
    X64Abi abi = target == DartTarget.X64 ? x64Abi(program, match) : null;
    if (target == DartTarget.X64 && abi == X64Abi.UNKNOWN) return null;
    boolean win64 = abi == X64Abi.WIN64;
    String convention = switch (target) {
      case ARM64 -> "__dart_arm64_leaf_c";
      case X64 -> win64 ? "__dart_leaf_c_win64" : "__dart_leaf_c";
    };
    var model = program.getCompilerSpec().getCallingConvention(convention);
    if (model == null) return null;

    var cpuRegs = switch (target) {
      case ARM64 -> ARM64_C_CPU;
      case X64 -> win64 ? X64_WIN64_CPU : X64_SYSV_CPU;
    };
    var fpRegs = switch (target) {
      case ARM64 -> ARM64_C_FP;
      case X64 -> win64 ? X64_WIN64_FP : X64_SYSV_FP;
    };

    var callTargetReg = call.getRegister(0);
    var callTargetBase = callTargetReg == null ? null : callTargetReg.getBaseRegister();

    var paramNames = new ArrayList<String>();
    var paramTypes = new ArrayList<DataType>();
    var expectedRegs = new ArrayList<Register>();
    if (win64) {
      // Win64 x64 (kArgumentIntRegXorFpuReg = true): slots 0..3 share positional
      // indices between RCX/RDX/R8/R9 and XMM0..3.
      for (int i = 0; i < cpuRegs.size(); i++) {
        var cReg = program.getRegister(cpuRegs.get(i));
        var fReg = program.getRegister(fpRegs.get(i));
        if (cReg == null || fReg == null) return null;
        boolean cDefined = !cReg.getBaseRegister().equals(callTargetBase)
            && DartRegisterLiveness.preparedArg(program, caller, call, cReg.getBaseRegister())
                == DartRegisterLiveness.State.DEFINED;
        boolean fDefined = DartRegisterLiveness.preparedArg(program, caller, call, fReg.getBaseRegister())
            == DartRegisterLiveness.State.DEFINED;
        if (cDefined && fDefined) break; // Ambiguous slot; stop conservatively.
        if (cDefined) {
          paramNames.add("arg" + (i + 1));
          paramTypes.add(Undefined8DataType.dataType);
          expectedRegs.add(cReg);
        } else if (fDefined) {
          paramNames.add("fpArg" + (i + 1));
          paramTypes.add(DoubleDataType.dataType);
          expectedRegs.add(fReg);
        } else {
          break;
        }
      }
    } else {
      int cpuCount = 0;
      for (var name : cpuRegs) {
        var reg = program.getRegister(name);
        if (reg == null) return null;
        var base = reg.getBaseRegister();
        if (base.equals(callTargetBase)) break;
        var state = DartRegisterLiveness.preparedArg(program, caller, call, base);
        if (state != DartRegisterLiveness.State.DEFINED) break;
        cpuCount++;
        paramNames.add("arg" + cpuCount);
        paramTypes.add(Undefined8DataType.dataType);
        expectedRegs.add(reg);
      }
      int fpCount = 0;
      for (var name : fpRegs) {
        var reg = program.getRegister(name);
        if (reg == null) return null;
        var state = DartRegisterLiveness.preparedArg(program, caller, call, reg.getBaseRegister());
        if (state != DartRegisterLiveness.State.DEFINED) break;
        fpCount++;
        paramNames.add("fpArg" + fpCount);
        paramTypes.add(DoubleDataType.dataType);
        expectedRegs.add(reg);
      }
    }

    DataType returnType = inferReturnType(program, caller, match.leaveEnd(), target);

    // Verify storage locations match the compiler spec cleanly.
    var checkTypes = new DataType[paramTypes.size() + 1];
    checkTypes[0] = returnType;
    for (int i = 0; i < paramTypes.size(); i++) checkTypes[i + 1] = paramTypes.get(i);
    var storage = model.getStorageLocations(program, checkTypes, true, false);
    for (int i = 0; i < expectedRegs.size(); i++) {
      var expected = expectedRegs.get(i);
      var loc = storage[i + 1];
      if (!loc.isRegisterStorage() || loc.size() != 8
          || !loc.getFirstVarnode().getAddress().equals(expected.getAddress())) return null;
    }

    return new LeafContract(convention, List.copyOf(paramNames), List.copyOf(paramTypes), returnType);
  }

  private record LeafContract(String name, List<String> parameters, List<DataType> parameterTypes,
      DataType returnType) implements DartThreadCalls.Contract {
    @Override public boolean noReturn() { return false; }
    @Override public String prototype(Program program) { return null; }
  }

  private enum X64Abi { SYSV, WIN64, UNKNOWN }

  /**
   * Determine the native x64 C ABI without assuming Windows binaries are PE
   * (Windows Flutter AOT ships ELF {@code app.so}). Combine file format,
   * persisted OS metadata when present, and Dart VM's mandatory Win64 32-byte
   * shadow space ({@code SUB RSP, >= 0x20} after {@code AND RSP, -0x10}).
   */
  private static X64Abi x64Abi(Program program, Match match) {
    String fmt = program.getExecutableFormat();
    if (fmt != null && fmt.contains("PE")) return X64Abi.WIN64;
    if (fmt != null && fmt.contains("Mach-O")) return X64Abi.SYSV;
    String os = program.getOptions("ghidart.L2").getString("targetOs", "");
    if ("windows".equalsIgnoreCase(os)) return X64Abi.WIN64;
    if ("linux".equalsIgnoreCase(os) || "macos".equalsIgnoreCase(os)
        || "android".equalsIgnoreCase(os)) {
      return match.win64ShadowSpace() ? X64Abi.UNKNOWN : X64Abi.SYSV;
    }
    return match.win64ShadowSpace() ? X64Abi.WIN64 : X64Abi.SYSV;
  }

  private static Match matchFromCall(Program program, Function caller, Instruction call) {
    var cursor = straightLinePrev(program, caller, call);
    for (int i = 0; i < PRE_CALL_LIMIT && cursor != null; i++) {
      if (isAlignInstruction(program, cursor)) {
        var match = matchFromAlign(program, cursor);
        if (match != null && match.call().getAddress().equals(call.getAddress())) return match;
        return null;
      }
      if (cursor.getFlowType().isCall()) return null;
      cursor = straightLinePrev(program, caller, cursor);
    }
    return null;
  }

  private static Match matchFromAlign(Program program, Instruction align) {
    var target = DartTarget.of(program);
    if (target == null) return null;
    var caller = program.getFunctionManager().getFunctionContaining(align.getAddress());
    return switch (target) {
      case ARM64 -> matchArm64(program, caller, align);
      case X64 -> matchX64(program, caller, align);
    };
  }

  private static boolean isAlignInstruction(Program program, Instruction ins) {
    var target = DartTarget.of(program);
    if (target == DartTarget.ARM64) {
      var vmsp = program.getRegister("x15");
      if (vmsp == null || !"and".equals(ins.getMnemonicString())) return false;
      return vmsp.equals(ins.getRegister(0)) && vmsp.equals(ins.getRegister(1))
          && scalarEquals(ins, 2, -16L);
    }
    if (target == DartTarget.X64) {
      var rsp = program.getRegister("RSP");
      if (rsp == null || !"AND".equals(ins.getMnemonicString())) return false;
      return rsp.equals(ins.getRegister(0)) && scalarEquals(ins, 1, -16L);
    }
    return false;
  }

  private static Match matchArm64(Program program, Function caller, Instruction align) {
    if (!isAlignInstruction(program, align)) return null;
    var vmsp = program.getRegister("x15");
    var fp = program.getRegister("x29");
    var lr = program.getRegister("x30");
    var csp = program.getRegister("sp");
    var thr = program.getRegister("THR");
    if (vmsp == null || fp == null || lr == null || csp == null || thr == null) return null;

    // 1. Prologue: [optional sub x15, x15, #imm] preceded by EnterCFrame
    // (stp/str FP, [VMSP, #-16/-8]!; mov FP, VMSP) or Dart 2.10–2.17 (mov xSaved, VMSP).
    var cur = straightLinePrev(program, caller, align);
    if (cur == null) return null;
    if ("sub".equals(cur.getMnemonicString()) && vmsp.equals(cur.getRegister(0))
        && vmsp.equals(cur.getRegister(1)) && cur.getScalar(2) != null) {
      cur = straightLinePrev(program, caller, cur);
      if (cur == null) return null;
    }
    Register savedSpReg = null;
    Instruction enter = null;
    int framePush = 0;
    if ("mov".equals(cur.getMnemonicString()) && vmsp.equals(cur.getRegister(1))
        && cur.getRegister(0) != null) {
      var dst = cur.getRegister(0);
      if (fp.equals(dst)) {
        var push = straightLinePrev(program, caller, cur);
        if (push == null) return null;
        if (isArm64FramePush(push, fp, lr, vmsp, 16)) {
          savedSpReg = fp;
          enter = cur;
          framePush = 16;
        } else if (isArm64FramePush(push, fp, lr, vmsp, 8)) {
          savedSpReg = fp;
          enter = cur;
          framePush = 8;
        }
      } else if (ARM64_SAVED_SP_REGS.contains(dst.getName())) {
        savedSpReg = dst;
        framePush = 0;
      }
    }
    if (savedSpReg == null) return null;

    // 2. Pre-call setup: straight line from align to blr targetReg, requiring mov sp, x15.
    boolean sawMovSp = false;
    Long preTagOffset = null;
    Register preTagReg = null;
    Instruction call = null;
    var step = straightLineNext(program, caller, align);
    for (int i = 0; i < PRE_CALL_LIMIT && step != null; i++) {
      if (step.getFlowType().isCall()) {
        if (step.getFlowType().isComputed() && step.getRegister(0) != null) call = step;
        break;
      }
      if (step.getFlowType().isJump() || step.getFlowType().isTerminal()) return null;
      if (writesBase(step, savedSpReg) || (enter != null && readsBase(step, fp))) return null;
      boolean isMovSp = "mov".equals(step.getMnemonicString()) && csp.equals(step.getRegister(0))
          && vmsp.equals(step.getRegister(1));
      boolean isSpSub = isConstSpSub(step, vmsp);
      if (writesBase(step, vmsp) && !isSpSub) return null;
      // Reject if the aligned stack pointer is observed (e.g. stack-passed C
      // arguments, stack-address escape, or frame accesses off aligned SP).
      if ((readsBase(step, vmsp) || readsBase(step, csp)) && !isMovSp && !isSpSub) return null;
      if (isMovSp) {
        sawMovSp = true;
      }
      if ("str".equals(step.getMnemonicString()) && step.getRegister(0) != null) {
        Long off = thrMemOffset(step, 1, thr);
        if (off != null) {
          preTagOffset = off;
          preTagReg = step.getRegister(0);
        }
      }
      step = straightLineNext(program, caller, step);
    }
    if (call == null || !sawMovSp) return null;
    if (preTagReg != null && !preTagReg.equals(call.getRegister(0))) preTagOffset = null;

    // 3. Post-call epilogue: straight line restoring sp, vm_tag (optional), VMSP = savedSpReg,
    // and matching ldp/ldr FP pop.
    boolean sawRestoreSp = false;
    Long provedVmTag = null;
    Register lastTagImmReg = null;
    Instruction restoreVmsp = null;
    step = straightLineNext(program, caller, call);
    for (int i = 0; i < POST_CALL_LIMIT && step != null; i++) {
      if (step.getFlowType().isCall() || step.getFlowType().isJump()
          || step.getFlowType().isTerminal()) return null;
      if ("mov".equals(step.getMnemonicString()) && vmsp.equals(step.getRegister(0))
          && savedSpReg.equals(step.getRegister(1))) {
        restoreVmsp = step;
        break;
      }
      if (writesBase(step, savedSpReg) || (enter != null && readsBase(step, fp))) return null;
      if (readsBase(step, vmsp) || readsBase(step, csp)) return null;
      if (writesBase(step, csp)) sawRestoreSp = true;
      if ("mov".equals(step.getMnemonicString()) && step.getRegister(0) != null
          && scalarEquals(step, 1, K_DART_TAG_ID)) {
        lastTagImmReg = step.getRegister(0);
      } else if ("str".equals(step.getMnemonicString()) && preTagOffset != null
          && lastTagImmReg != null && lastTagImmReg.equals(step.getRegister(0))) {
        Long off = thrMemOffset(step, 1, thr);
        if (off != null && off.equals(preTagOffset)) provedVmTag = preTagOffset;
      }
      step = straightLineNext(program, caller, step);
    }
    if (restoreVmsp == null) return null;
    Instruction leaveEnd = restoreVmsp;
    if (framePush > 0) {
      if (!sawRestoreSp) return null;
      var pop = straightLineNext(program, caller, restoreVmsp);
      if (pop == null || !isArm64FramePop(pop, fp, lr, vmsp, framePush)) return null;
      leaveEnd = pop;
    } else if (!sawRestoreSp) {
      // Dart 2.10–2.17 places mov sp, x19 right after mov x15, x20.
      var after = straightLineNext(program, caller, restoreVmsp);
      if (after == null || !writesBase(after, csp)) return null;
      leaveEnd = after;
    }
    return new Match(enter, align, call, leaveEnd, provedVmTag, false);
  }

  private static Match matchX64(Program program, Function caller, Instruction align) {
    if (!isAlignInstruction(program, align)) return null;
    var rsp = program.getRegister("RSP");
    var rbp = program.getRegister("RBP");
    var thr = program.getRegister("THR");
    if (rsp == null || rbp == null || thr == null) return null;

    // 1. Prologue: PUSH RBP; MOV RBP, RSP; [optional SUB RSP, #imm]; AND RSP, -0x10.
    var cur = straightLinePrev(program, caller, align);
    if (cur == null) return null;
    if ("SUB".equals(cur.getMnemonicString()) && rsp.equals(cur.getRegister(0))
        && cur.getScalar(1) != null) {
      cur = straightLinePrev(program, caller, cur);
      if (cur == null) return null;
    }
    if (!"MOV".equals(cur.getMnemonicString()) || !rbp.equals(cur.getRegister(0))
        || !rsp.equals(cur.getRegister(1))) return null;
    var enter = cur;
    var push = straightLinePrev(program, caller, cur);
    if (push == null || !"PUSH".equals(push.getMnemonicString())
        || !rbp.equals(push.getRegister(0))) return null;

    // 2. Pre-call setup: straight line to CALL reg (or CALL [THR + off]).
    Long preTagOffset = null;
    Register preTagReg = null;
    Instruction call = null;
    long postAlignReserve = 0;
    var step = straightLineNext(program, caller, align);
    for (int i = 0; i < PRE_CALL_LIMIT && step != null; i++) {
      if (step.getFlowType().isCall()) {
        if (step.getFlowType().isComputed()
            && (step.getRegister(0) != null || DartX64Helpers.threadOffset(step, 0) >= 0)) {
          call = step;
        }
        break;
      }
      if (step.getFlowType().isJump() || step.getFlowType().isTerminal()) return null;
      if (writesBase(step, rbp) || readsBase(step, rbp)) return null;
      boolean isSpSub = isConstSpSub(step, rsp);
      if (writesBase(step, rsp) && !isSpSub) return null;
      // Reject if the aligned RSP is observed (stack args, address-of-stack,
      // PUSH, or memory accesses relative to aligned RSP).
      if (readsBase(step, rsp) && !isSpSub) return null;
      if (isSpSub && step.getScalar(1) != null) {
        postAlignReserve += step.getScalar(1).getUnsignedValue();
      }
      if ("MOV".equals(step.getMnemonicString()) && step.getRegister(1) != null) {
        Long off = thrMemOffset(step, 0, thr);
        if (off != null) {
          preTagOffset = off;
          preTagReg = step.getRegister(1);
        }
      }
      step = straightLineNext(program, caller, step);
    }
    if (call == null) return null;
    if (preTagReg != null && call.getRegister(0) != null && !preTagReg.equals(call.getRegister(0))) {
      preTagOffset = null;
    }

    // 3. Post-call epilogue: optional vm_tag = 8, optional ADD RSP, #imm, optional LEA RSP, [RBP], MOV RSP, RBP; POP RBP.
    Long provedVmTag = null;
    Instruction restoreRsp = null;
    step = straightLineNext(program, caller, call);
    for (int i = 0; i < POST_CALL_LIMIT && step != null; i++) {
      if (step.getFlowType().isCall() || step.getFlowType().isJump()
          || step.getFlowType().isTerminal()) return null;
      if ("MOV".equals(step.getMnemonicString()) && rsp.equals(step.getRegister(0))
          && rbp.equals(step.getRegister(1))) {
        restoreRsp = step;
        break;
      }
      if (writesBase(step, rbp)) return null;
      if (readsBase(step, rbp)
          && !("LEA".equals(step.getMnemonicString()) && rsp.equals(step.getRegister(0)))) {
        return null;
      }
      boolean isSpAdd = "ADD".equals(step.getMnemonicString()) && rsp.equals(step.getRegister(0))
          && step.getScalar(1) != null;
      if (readsBase(step, rsp) && !isSpAdd) return null;
      if ("MOV".equals(step.getMnemonicString()) && preTagOffset != null
          && scalarEquals(step, 1, K_DART_TAG_ID)) {
        Long off = thrMemOffset(step, 0, thr);
        if (off != null && off.equals(preTagOffset)) provedVmTag = preTagOffset;
      }
      step = straightLineNext(program, caller, step);
    }
    if (restoreRsp == null) return null;
    var pop = straightLineNext(program, caller, restoreRsp);
    if (pop == null || !"POP".equals(pop.getMnemonicString())
        || !rbp.equals(pop.getRegister(0))) return null;
    return new Match(enter, align, call, pop, provedVmTag, postAlignReserve >= 0x20);
  }

  private static DataType inferReturnType(Program program, Function caller, Instruction leaveEnd,
      DartTarget target) {
    var wordReg = program.getRegister(target == DartTarget.ARM64 ? "x0" : "RAX");
    var fpReg = program.getRegister(target == DartTarget.ARM64 ? "d0" : "XMM0_Qa");
    if (wordReg == null || fpReg == null) return Undefined8DataType.dataType;
    var wordBase = wordReg.getBaseRegister();
    var fpBase = fpReg.getBaseRegister();

    boolean wordLive = true;
    boolean fpLive = true;
    var cur = leaveEnd.getNext();
    for (int i = 0; i < POST_LEAVE_LIMIT && cur != null && caller.getBody().contains(cur.getAddress()); i++) {
      if (cur.getFlowType().isTerminal()) {
        if (fpLive && caller.getReturnType() instanceof DoubleDataType) return DoubleDataType.dataType;
        if (wordLive && !(caller.getReturnType() instanceof VoidDataType)) {
          return UnsignedLongLongDataType.dataType;
        }
        return VoidDataType.dataType;
      }
      if (cur.getFlowType().isCall()) {
        // Direct call consumes its own inputs before clobbering return regs; stay conservative.
        return wordLive ? UnsignedLongLongDataType.dataType : VoidDataType.dataType;
      }
      boolean readsWord = false;
      boolean readsFp = false;
      for (var in : cur.getInputObjects()) {
        if (!(in instanceof Register r)) continue;
        var base = r.getBaseRegister();
        if (wordLive && base.equals(wordBase)) readsWord = true;
        if (fpLive && base.equals(fpBase)) readsFp = true;
      }
      // Reject XOR EAX, EAX / SUB EAX, EAX zeroing idioms as reads of wordBase.
      if (readsWord && isSelfZeroing(cur, wordBase)) readsWord = false;
      if (readsFp && !readsWord) return DoubleDataType.dataType;
      if (readsWord) return UnsignedLongLongDataType.dataType;

      for (var out : cur.getResultObjects()) {
        if (!(out instanceof Register r)) continue;
        var base = r.getBaseRegister();
        if (base.equals(wordBase)) wordLive = false;
        if (base.equals(fpBase)) fpLive = false;
      }
      if (!wordLive && !fpLive) return VoidDataType.dataType;
      if (cur.getFlowType().isJump() && !cur.getFlowType().isConditional()
          && cur.getFlows().length == 1) {
        cur = program.getListing().getInstructionAt(cur.getFlows()[0]);
        continue;
      }
      if (!cur.getFlowType().isFallthrough()) break;
      cur = cur.getNext();
    }
    if (wordLive) return UnsignedLongLongDataType.dataType;
    return fpLive ? DoubleDataType.dataType : VoidDataType.dataType;
  }

  private static boolean isSelfZeroing(Instruction ins, Register base) {
    String mnem = ins.getMnemonicString();
    if (!"XOR".equals(mnem) && !"SUB".equals(mnem) && !"eor".equals(mnem) && !"sub".equals(mnem)) {
      return false;
    }
    var r0 = ins.getRegister(0);
    var r1 = ins.getRegister(1);
    return r0 != null && r1 != null && r0.equals(r1) && r0.getBaseRegister().equals(base);
  }

  private static boolean isArm64FramePush(Instruction ins, Register fp, Register lr,
      Register vmsp, int bytes) {
    if (bytes == 16) {
      return "stp".equals(ins.getMnemonicString()) && fp.equals(ins.getRegister(0))
          && lr.equals(ins.getRegister(1)) && hasBaseAndOffset(ins, 2, vmsp, -16L);
    }
    return "str".equals(ins.getMnemonicString()) && fp.equals(ins.getRegister(0))
        && hasBaseAndOffset(ins, 1, vmsp, -8L);
  }

  private static boolean isArm64FramePop(Instruction ins, Register fp, Register lr,
      Register vmsp, int bytes) {
    if (bytes == 16) {
      return "ldp".equals(ins.getMnemonicString()) && fp.equals(ins.getRegister(0))
          && lr.equals(ins.getRegister(1)) && hasBaseAndOffset(ins, 2, vmsp, 16L);
    }
    return "ldr".equals(ins.getMnemonicString()) && fp.equals(ins.getRegister(0))
        && hasBaseAndOffset(ins, 1, vmsp, 8L);
  }

  private static boolean isConstSpSub(Instruction ins, Register sp) {
    String m = ins.getMnemonicString();
    if ("sub".equals(m)) {
      return sp.equals(ins.getRegister(0)) && sp.equals(ins.getRegister(1))
          && ins.getScalar(2) != null;
    }
    return "SUB".equals(m) && sp.equals(ins.getRegister(0)) && ins.getScalar(1) != null;
  }

  private static boolean writesBase(Instruction ins, Register target) {
    var base = target.getBaseRegister();
    for (var out : ins.getResultObjects()) {
      if (out instanceof Register r && r.getBaseRegister().equals(base)) return true;
    }
    return false;
  }

  private static boolean readsBase(Instruction ins, Register target) {
    var base = target.getBaseRegister();
    for (var in : ins.getInputObjects()) {
      if (in instanceof Register r && r.getBaseRegister().equals(base)) return true;
    }
    return false;
  }

  private static boolean scalarEquals(Instruction ins, int opIndex, long expected) {
    if (opIndex >= ins.getNumOperands()) return false;
    var s = ins.getScalar(opIndex);
    if (s != null) return s.getSignedValue() == expected || s.getUnsignedValue() == expected;
    var objs = ins.getOpObjects(opIndex);
    return objs.length == 1 && objs[0] instanceof Scalar sc
        && (sc.getSignedValue() == expected || sc.getUnsignedValue() == expected);
  }

  private static boolean hasBaseAndOffset(Instruction ins, int opIndex, Register base, long offset) {
    if (opIndex >= ins.getNumOperands()) return false;
    Register reg = null;
    Long off = null;
    for (var part : ins.getOpObjects(opIndex)) {
      if (part instanceof Register r) {
        if (reg != null) return false;
        reg = r;
      } else if (part instanceof Scalar s) {
        off = s.getSignedValue();
      }
    }
    return base.equals(reg) && off != null && off == offset;
  }

  private static Long thrMemOffset(Instruction ins, int opIndex, Register thr) {
    if (opIndex >= ins.getNumOperands()) return null;
    Register base = null;
    long off = 0;
    for (var part : ins.getOpObjects(opIndex)) {
      if (part instanceof Register r) {
        if (base != null) return null;
        base = r;
      } else if (part instanceof Scalar s) {
        off = s.getSignedValue();
      }
    }
    return thr.equals(base) && off >= 0 ? off : null;
  }

  private static Instruction straightLinePrev(Program program, Function caller, Instruction at) {
    if (caller != null && at.getAddress().equals(caller.getEntryPoint())) return null;
    for (var ref : program.getReferenceManager().getReferencesTo(at.getAddress())) {
      if (ref.getReferenceType().isFlow()) return null;
    }
    var prev = at.getPrevious();
    if (prev == null || !prev.getFlowType().hasFallthrough()
        || !at.getAddress().equals(prev.getFallThrough())) return null;
    if (caller != null && !caller.getBody().contains(prev.getAddress())) return null;
    return prev;
  }

  private static Instruction straightLineNext(Program program, Function caller, Instruction at) {
    var next = at.getNext();
    if (next == null || !at.getFlowType().hasFallthrough()
        || !next.getAddress().equals(at.getFallThrough())) return null;
    if (caller != null && !caller.getBody().contains(next.getAddress())) return null;
    for (var ref : program.getReferenceManager().getReferencesTo(next.getAddress())) {
      if (ref.getReferenceType().isFlow()) return null;
    }
    return next;
  }
}
