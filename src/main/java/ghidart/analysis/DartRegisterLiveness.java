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
    var preds = predecessors(program, caller, call);
    if (preds == null) return State.UNKNOWN;
    if (preds.isEmpty()) return State.ABSENT;
    var memo = new HashMap<Address, State>();
    var visiting = new HashSet<Address>();
    int[] budget = {256};
    boolean sawDefined = false;
    for (var pred : preds) {
      var state = walkBack(program, caller, pred, targetBase, visiting, memo, budget);
      if (state == State.UNKNOWN || state == State.ABSENT) return state;
      sawDefined = true;
    }
    return sawDefined ? State.DEFINED : State.ABSENT;
  }

  private static State walkBack(Program program, Function caller, Instruction start,
      Register targetBase, Set<Address> visiting, Map<Address, State> memo, int[] budget) {
    var startAddr = start.getAddress();
    var cached = memo.get(startAddr);
    if (cached != null) return cached;
    if (visiting.contains(startAddr)) return null; // Back-edge cycle; ignore unless all paths cycle.
    if (--budget[0] < 0) return State.UNKNOWN;
    visiting.add(startAddr);
    try {
      var cur = start;
      while (cur != null) {
        if (--budget[0] < 0) return State.UNKNOWN;
        if (cur.getFlowType().isCall()) {
          if (!callPreserves(program, caller, cur, targetBase)) {
            memo.put(startAddr, State.ABSENT);
            return State.ABSENT;
          }
        } else {
          // Check writes before reads: an instruction reads inputs before writing outputs.
          for (var out : cur.getResultObjects()) {
            if (out instanceof Register r && r.getBaseRegister().equals(targetBase)) {
              memo.put(startAddr, State.DEFINED);
              return State.DEFINED;
            }
          }
          for (var in : cur.getInputObjects()) {
            if (in instanceof Register r && r.getBaseRegister().equals(targetBase)) {
              memo.put(startAddr, State.ABSENT);
              return State.ABSENT;
            }
          }
        }
        var preds = predecessors(program, caller, cur);
        if (preds == null) return State.UNKNOWN;
        if (preds.isEmpty()) {
          memo.put(startAddr, State.ABSENT);
          return State.ABSENT;
        }
        if (preds.size() == 1 && !visiting.contains(preds.get(0).getAddress())
            && !memo.containsKey(preds.get(0).getAddress())) {
          cur = preds.get(0);
          continue;
        }
        boolean sawDefined = false;
        for (var pred : preds) {
          var state = walkBack(program, caller, pred, targetBase, visiting, memo, budget);
          if (state == null) continue; // Cycle edge
          if (state == State.UNKNOWN || state == State.ABSENT) {
            memo.put(startAddr, state);
            return state;
          }
          sawDefined = true;
        }
        var res = sawDefined ? State.DEFINED : State.ABSENT;
        memo.put(startAddr, res);
        return res;
      }
      return State.ABSENT;
    } finally {
      visiting.remove(startAddr);
    }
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
