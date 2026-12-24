package ghidart.analysis;

import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Bounded all-paths backwards machine-register liveness inside one function. */
final class DartRegisterLiveness {
  enum State { DEFINED, ABSENT, UNKNOWN }

  private DartRegisterLiveness() {}

  /**
   * Return {@link State#DEFINED} iff every non-cyclic path reaching {@code call}
   * writes {@code targetBase} without subsequently reading it (or hitting a
   * killing call or function entry).
   */
  static State preparedArg(Program program, Function caller, Instruction call, Register targetBase) {
    return walkAllPreds(program, caller, call, targetBase, true);
  }

  /**
   * Return {@link State#DEFINED} iff every non-cyclic path from function entry
   * to {@code point} definitively defines {@code targetBase} (via a pure write,
   * zeroing idiom, or word-returning call) without subsequently killing it via
   * a void call. Reads of {@code targetBase} are permitted (e.g. a loop index
   * tested before {@code ret}); self-modifying writes keep walking backwards.
   */
  static State mustDefine(Program program, Function function, Instruction point, Register targetBase) {
    return walkAllPreds(program, function, point, targetBase, false);
  }

  /**
   * Return {@code true} iff on every non-cyclic path from {@code caller}'s entry
   * to {@code point}, {@code targetBase} is neither written, read, nor clobbered
   * by any intervening call (a pure pass-through input register).
   */
  static boolean unmodifiedAndUnread(Program program, Function caller, Instruction point,
      Register targetBase) {
    var preds = predecessors(program, caller, point);
    if (preds == null || preds.isEmpty()) return preds != null;
    var memo = new HashMap<Address, Boolean>();
    var visiting = new HashSet<Address>();
    int[] budget = {2048};
    for (var pred : preds) {
      Boolean ok = walkUntouched(program, caller, pred, targetBase, visiting, memo, budget);
      if (ok != null && !ok) return false;
    }
    return true;
  }

  private static Boolean walkUntouched(Program program, Function caller, Instruction start,
      Register targetBase, Set<Address> visiting, Map<Address, Boolean> memo, int[] budget) {
    var startAddr = start.getAddress();
    var cached = memo.get(startAddr);
    if (cached != null) return cached;
    if (visiting.contains(startAddr)) return null;
    if (--budget[0] < 0) return Boolean.FALSE;
    visiting.add(startAddr);
    var trail = new ArrayList<Address>();
    trail.add(startAddr);
    Boolean result = Boolean.TRUE;
    try {
      var cur = start;
      while (cur != null) {
        if (--budget[0] < 0) { result = Boolean.FALSE; return result; }
        if (cur.getFlowType().isCall()) {
          if (!callPreserves(program, caller, cur, targetBase)) {
            result = Boolean.FALSE;
            return result;
          }
        } else {
          for (var out : cur.getResultObjects()) {
            if (out instanceof Register r && r.getBaseRegister().equals(targetBase)) {
              result = Boolean.FALSE;
              return result;
            }
          }
          for (var in : cur.getInputObjects()) {
            if (in instanceof Register r && r.getBaseRegister().equals(targetBase)) {
              result = Boolean.FALSE;
              return result;
            }
          }
        }
        var preds = predecessors(program, caller, cur);
        if (preds == null) { result = Boolean.FALSE; return result; }
        if (preds.isEmpty()) { result = Boolean.TRUE; return result; }
        if (preds.size() == 1) {
          var nextAddr = preds.get(0).getAddress();
          var hit = memo.get(nextAddr);
          if (hit != null) { result = hit; return result; }
          if (visiting.contains(nextAddr)) { result = null; return null; }
          visiting.add(nextAddr);
          trail.add(nextAddr);
          cur = preds.get(0);
          continue;
        }
        for (var pred : preds) {
          Boolean ok = walkUntouched(program, caller, pred, targetBase, visiting, memo, budget);
          if (ok != null && !ok) { result = Boolean.FALSE; return result; }
        }
        result = Boolean.TRUE;
        return result;
      }
      return result;
    } finally {
      for (var addr : trail) {
        visiting.remove(addr);
        if (result != null) memo.put(addr, result);
      }
    }
  }

  private static State walkAllPreds(Program program, Function caller, Instruction point,
      Register targetBase, boolean rejectAfterRead) {
    var preds = predecessors(program, caller, point);
    if (preds == null) return State.UNKNOWN;
    if (preds.isEmpty()) return State.ABSENT;
    var memo = new HashMap<Address, State>();
    var visiting = new HashSet<Address>();
    int[] budget = {2048};
    boolean sawDefined = false;
    for (var pred : preds) {
      var state = walkBack(program, caller, pred, targetBase, rejectAfterRead, visiting, memo, budget);
      if (state == State.UNKNOWN || state == State.ABSENT) return state;
      sawDefined = true;
    }
    return sawDefined ? State.DEFINED : State.ABSENT;
  }

  private static State walkBack(Program program, Function caller, Instruction start,
      Register targetBase, boolean rejectAfterRead, Set<Address> visiting,
      Map<Address, State> memo, int[] budget) {
    var startAddr = start.getAddress();
    var cached = memo.get(startAddr);
    if (cached != null) return cached;
    if (visiting.contains(startAddr)) return null; // Back-edge cycle; ignore unless all paths cycle.
    if (--budget[0] < 0) return State.UNKNOWN;
    visiting.add(startAddr);
    var trail = new ArrayList<Address>();
    trail.add(startAddr);
    State result = State.ABSENT;
    try {
      var cur = start;
      while (cur != null) {
        if (--budget[0] < 0) { result = State.UNKNOWN; return result; }
        if (cur.getFlowType().isCall()) {
          if (!rejectAfterRead && callReturnsIn(program, caller, cur, targetBase)) {
            result = State.DEFINED;
            return result;
          }
          if (!callPreserves(program, caller, cur, targetBase)) {
            result = State.ABSENT;
            return result;
          }
        } else {
          boolean writes = false;
          for (var out : cur.getResultObjects()) {
            if (out instanceof Register r && r.getBaseRegister().equals(targetBase)) {
              writes = true;
              break;
            }
          }
          boolean reads = false;
          for (var in : cur.getInputObjects()) {
            if (in instanceof Register r && r.getBaseRegister().equals(targetBase)) {
              reads = true;
              break;
            }
          }
          if (writes) {
            // For preparedArg, any write satisfies definition; for mustDefine,
            // a self-modifying op (e.g. ADD RAX, 1) requires an earlier def
            // unless it is a zeroing idiom (XOR EAX, EAX).
            if (rejectAfterRead || !reads || isZeroingIdiom(cur, targetBase)) {
              result = State.DEFINED;
              return result;
            }
          } else if (reads && rejectAfterRead) {
            result = State.ABSENT;
            return result;
          }
        }
        var preds = predecessors(program, caller, cur);
        if (preds == null) { result = State.UNKNOWN; return result; }
        if (preds.isEmpty()) { result = State.ABSENT; return result; }
        if (preds.size() == 1) {
          var nextAddr = preds.get(0).getAddress();
          var hit = memo.get(nextAddr);
          if (hit != null) { result = hit; return result; }
          if (visiting.contains(nextAddr)) { result = null; return null; }
          visiting.add(nextAddr);
          trail.add(nextAddr);
          cur = preds.get(0);
          continue;
        }
        boolean sawDefined = false;
        boolean sawCycle = false;
        for (var pred : preds) {
          var state = walkBack(program, caller, pred, targetBase, rejectAfterRead, visiting, memo, budget);
          if (state == null) { sawCycle = true; continue; } // Cycle edge
          if (state == State.UNKNOWN || state == State.ABSENT) {
            result = state;
            return result;
          }
          sawDefined = true;
        }
        result = sawDefined ? State.DEFINED : (sawCycle ? null : State.ABSENT);
        return result;
      }
      return result;
    } finally {
      for (var addr : trail) {
        visiting.remove(addr);
        if (result != null) memo.put(addr, result);
      }
    }
  }

  static boolean isZeroingIdiom(Instruction ins, Register targetBase) {
    if (targetBase == null) return false;
    String m = ins.getMnemonicString();
    if (("XOR".equals(m) || "SUB".equals(m)) && ins.getNumOperands() == 2) {
      var r0 = ins.getRegister(0);
      return r0 != null && r0.equals(ins.getRegister(1))
          && r0.getBaseRegister().equals(targetBase);
    }
    if (("eor".equals(m) || "sub".equals(m)) && ins.getNumOperands() == 3) {
      var r0 = ins.getRegister(0);
      var r1 = ins.getRegister(1);
      return r0 != null && r1 != null && r1.equals(ins.getRegister(2))
          && r0.getBaseRegister().equals(targetBase) && r1.getBaseRegister().equals(targetBase);
    }
    return false;
  }

  private static boolean callReturnsIn(Program program, Function caller, Instruction call,
      Register targetBase) {
    var sig = DartRuntimeCalls.callSignature(program, caller, call.getAddress());
    if (sig != null) {
      if (sig.hasNoReturn() || sig.getReturnType() instanceof ghidra.program.model.data.VoidDataType) {
        return false;
      }
      var model = program.getCompilerSpec().getCallingConvention(sig.getCallingConventionName());
      if (model == null) return false;
      var storage = model.getStorageLocations(program,
          new ghidra.program.model.data.DataType[] {sig.getReturnType()}, true, false)[0];
      return storage.isRegisterStorage() && storage.getRegister() != null
          && storage.getRegister().getBaseRegister().equals(targetBase);
    }
    if (!call.getFlowType().isComputed() && call.getFlows().length == 1) {
      var target = program.getFunctionManager().getFunctionAt(call.getFlows()[0]);
      if (target == null || target.isExternal() || target.hasNoReturn()) return false;
      var storage = target.getReturn().getVariableStorage();
      return storage.isRegisterStorage() && storage.getRegister() != null
          && storage.getRegister().getBaseRegister().equals(targetBase);
    }
    return false;
  }

  private static List<Instruction> predecessors(Program program, Function caller, Instruction at) {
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

  private static boolean callPreserves(Program program, Function caller, Instruction call,
      Register targetBase) {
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
