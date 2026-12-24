package ghidart.analysis;

import com.google.gson.JsonParser;
import ghidart.snapshot.DartObjectFacts;
import ghidart.snapshot.DartObjectGraph;
import ghidart.snapshot.DartPoolValues;
import ghidart.target.DartTarget;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.program.database.function.OverlappingFunctionException;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.JumpTable;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;
import ghidra.util.exception.DuplicateNameException;
import ghidra.util.task.TaskMonitor;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Recovers Dart AOT {@code IndirectGotoInstr} switch jump tables backed by
 * immutable ObjectPool {@code Int32} {@code TypedData} offset arrays.
 *
 * <p>Dart SDK ({@code il_arm64.cc} / {@code il_x64.cc} {@code IndirectGotoInstr::EmitNativeCode})
 * computes {@code target = codeBase + int32_table[index]} and executes an indirect
 * branch ({@code br rTarget} / {@code JMP rTarget}). Because the table lives in
 * the serialized snapshot's {@code TypedData} payload rather than inline `.rodata`,
 * Ghidra's native switch analyzer cannot see it without these validated targets.
 */
final class DartSwitchTables {
  private static final int MAX_BACKWARD_STEPS = 20;
  private static final int MAX_TABLE_ENTRIES = 4096;

  private DartSwitchTables() {}

  /** Find all validated Dart TypedData switch jump tables inside {@code body}. */
  static Map<Address, Set<Address>> findInBody(Program program, AddressSetView body,
      AddressSetView region, TaskMonitor monitor) throws CancelledException {
    var result = new LinkedHashMap<Address, Set<Address>>();
    var arch = DartTarget.of(program);
    if (arch == null) return result;
    for (var ins : program.getListing().getInstructions(body, true)) {
      monitor.checkCancelled();
      if (!ins.getFlowType().isJump() || !ins.getFlowType().isComputed()) continue;
      var targets = resolveTargets(program, body, ins, region, arch);
      if (targets != null && !targets.isEmpty()) {
        result.put(ins.getAddress(), new LinkedHashSet<>(targets));
      }
    }
    return result;
  }

  /**
   * Recover Dart TypedData switch jump tables for existing functions (including
   * already-imported L2/L1 databases) before ABI analysis skips incomplete CFGs.
   * Disassembles uncovered targets, installs {@code COMPUTED_JUMP} references,
   * expands the function body when non-overlapping, and clears {@code INCOMPLETE_TAG}
   * if no unresolved indirect jumps remain.
   */
  static int recoverForFunctions(Program program, List<Function> functions, TaskMonitor monitor)
      throws CancelledException {
    var arch = DartTarget.of(program);
    if (arch == null) return 0;
    var region = program.getMemory().getExecuteSet()
        .intersect(program.getMemory().getLoadedAndInitializedAddressSet());
    int recovered = 0;
    for (var function : functions) {
      monitor.checkCancelled();
      if (function == null || function.isExternal() || function.isThunk()) continue;
      boolean changed = false;
      for (var ins : program.getListing().getInstructions(function.getBody(), true)) {
        monitor.checkCancelled();
        if (!ins.getFlowType().isJump() || !ins.getFlowType().isComputed()) continue;
        boolean hasFlows = ins.getFlows().length != 0;
        boolean hasOverride = hasJumpTableOverride(program, function, ins.getAddress());
        if (hasFlows && hasOverride) continue;
        var targets = resolveTargets(program, function.getBody(), ins, region, arch);
        if (targets == null || targets.isEmpty()) continue;
        if (!hasFlows
            && !installJumpTargets(program, function, ins.getAddress(), new LinkedHashSet<>(targets),
                region, monitor)) {
          continue;
        }
        if (!hasOverride) {
          installJumpTableOverride(function, ins.getAddress(), targets);
        }
        recovered++;
        changed = true;
      }
      if (changed) {
        var expanded = CreateFunctionCmd.getFunctionBody(program, function.getEntryPoint(), false, monitor);
        if (expanded != null && !expanded.isEmpty()) {
          try {
            function.setBody(expanded);
          } catch (OverlappingFunctionException ignored) {
            // Keep existing L2/user body if expansion collides with a neighbor.
          }
        }
        if (DartFunctionAnalyzer.incomplete(function) && !hasUnresolvedIndirectJump(program, function)) {
          function.removeTag(DartFunctionAnalyzer.INCOMPLETE_TAG);
        }
      }
    }
    return recovered;
  }

  /**
   * Recover Dart TypedData switches across snapshot code ranges right after
   * initial PP linking, returning only the ranges of functions that gained new
   * disassembled case blocks so their PP references can be linked immediately.
   */
  static List<DartPoolReferences.Range> recoverForRanges(Program program,
      List<DartPoolReferences.Range> ranges, TaskMonitor monitor) throws CancelledException {
    var arch = DartTarget.of(program);
    if (arch == null || ranges == null || ranges.isEmpty()) return List.of();
    var fm = program.getFunctionManager();
    var candidates = new ArrayList<Function>();
    var seen = new HashSet<Address>();
    for (var range : ranges) {
      monitor.checkCancelled();
      var fn = fm.getFunctionAt(range.start());
      if (fn != null && seen.add(fn.getEntryPoint())) {
        candidates.add(fn);
      }
    }
    var expandedRanges = new ArrayList<DartPoolReferences.Range>();
    var region = program.getMemory().getExecuteSet()
        .intersect(program.getMemory().getLoadedAndInitializedAddressSet());
    for (var fn : candidates) {
      monitor.checkCancelled();
      if (fn.isExternal() || fn.isThunk()) continue;
      boolean changed = false;
      for (var ins : program.getListing().getInstructions(fn.getBody(), true)) {
        monitor.checkCancelled();
        if (!ins.getFlowType().isJump() || !ins.getFlowType().isComputed()) continue;
        boolean hasFlows = ins.getFlows().length != 0;
        boolean hasOverride = hasJumpTableOverride(program, fn, ins.getAddress());
        if (hasFlows && hasOverride) continue;
        var targets = resolveTargets(program, fn.getBody(), ins, region, arch);
        if (targets == null || targets.isEmpty()) continue;
        if (!hasFlows
            && !installJumpTargets(program, fn, ins.getAddress(), new LinkedHashSet<>(targets),
                region, monitor)) {
          continue;
        }
        if (!hasOverride) {
          installJumpTableOverride(fn, ins.getAddress(), targets);
        }
        changed = true;
      }
      if (changed) {
        var expanded = CreateFunctionCmd.getFunctionBody(program, fn.getEntryPoint(), false, monitor);
        if (expanded != null && !expanded.isEmpty()) {
          try {
            fn.setBody(expanded);
          } catch (OverlappingFunctionException ignored) {
          }
        }
        if (DartFunctionAnalyzer.incomplete(fn) && !hasUnresolvedIndirectJump(program, fn)) {
          fn.removeTag(DartFunctionAnalyzer.INCOMPLETE_TAG);
        }
        for (var r : fn.getBody().getAddressRanges()) {
          expandedRanges.add(new DartPoolReferences.Range(r.getMinAddress(), r.getMaxAddress()));
        }
      }
    }
    return expandedRanges;
  }

  private static boolean hasUnresolvedIndirectJump(Program program, Function function) {
    for (var ins : program.getListing().getInstructions(function.getBody(), true)) {
      if (ins.getFlowType().isJump() && ins.getFlowType().isComputed()
          && ins.getFlows().length == 0) {
        return true;
      }
    }
    return false;
  }

  private static boolean installJumpTargets(Program program, Function function, Address branch,
      Set<Address> targets, AddressSetView region, TaskMonitor monitor) throws CancelledException {
    var destinations = new AddressSet();
    for (var target : targets) {
      var owner = program.getFunctionManager().getFunctionContaining(target);
      if (owner != null && !owner.getEntryPoint().equals(function.getEntryPoint())) {
        return false;
      }
      destinations.add(target);
    }
    var decode = new DisassembleCommand(destinations, region, true);
    decode.enableCodeAnalysis(false);
    decode.applyTo(program, monitor);
    monitor.checkCancelled();
    for (var target : targets) {
      if (program.getListing().getInstructionAt(target) == null) return false;
    }
    var refs = program.getReferenceManager();
    var added = new ArrayList<ghidra.program.model.symbol.Reference>();
    for (var target : targets) {
      if (refs.getReference(branch, target, -1) == null) {
        added.add(refs.addMemoryReference(branch, target,
            RefType.COMPUTED_JUMP, SourceType.ANALYSIS, -1));
      }
    }
    if (!added.isEmpty()) {
      var property = program.getUsrPropertyManager().getStringPropertyMap("ghidart.L1.jumps.v1");
      if (property == null) {
        try {
          property = program.getUsrPropertyManager().createStringPropertyMap("ghidart.L1.jumps.v1");
        } catch (DuplicateNameException e) {
          throw new IllegalStateException(e);
        }
      }
      property.add(branch, String.join(";",
          added.stream().map(r -> r.getToAddress().toString()).toList()));
    }
    return true;
  }

  private static boolean hasJumpTableOverride(Program program, Function function, Address branch) {
    var space = HighFunction.findOverrideSpace(function);
    if (space == null) return false;
    var symTab = program.getSymbolTable();
    for (var child = symTab.getSymbols(space); child.hasNext();) {
      var sym = child.next();
      if (sym.getObject() instanceof ghidra.program.model.symbol.Namespace ns) {
        var jt = JumpTable.readOverride(ns, symTab);
        if (jt != null && branch.equals(jt.getSwitchAddress())) return true;
      }
    }
    return false;
  }

  private static void installJumpTableOverride(Function function, Address branch, List<Address> targets) {
    try {
      var jt = new JumpTable(branch, new ArrayList<>(targets), true, 0);
      jt.writeOverride(function);
    } catch (ghidra.util.exception.InvalidInputException ignored) {
      // Leave COMPUTED_JUMP references intact if override cannot be written.
    }
  }

  private record TypedTable(Address dataAddress, int length) {}

  private static List<Address> resolveTargets(Program program, AddressSetView body,
      Instruction branch, AddressSetView region, DartTarget arch) {
    Register jumpReg = jumpTargetRegister(branch, arch);
    if (jumpReg == null) return null;
    Register jumpBase = jumpReg.getBaseRegister();

    var refs = program.getReferenceManager();
    Instruction cur = branch.getPrevious();
    Address nextExpected = branch.getAddress();

    // Phase 1: find `add jumpReg, regA, regB` (ARM64) or `ADD jumpReg, regB` (x64).
    Register[] addSources = null;
    int step = 0;
    for (; step < MAX_BACKWARD_STEPS && cur != null
        && nextExpected.equals(cur.getFallThrough())
        && body.contains(cur.getAddress())
        && !hasBranchEntry(refs, nextExpected); step++) {
      if (cur.getFlowType().isCall() || cur.getFlowType().isJump()
          || cur.getFlowType().isTerminal()) return null;
      if (definesBase(cur, jumpBase)) {
        addSources = extractAddSources(cur, jumpBase, arch);
        nextExpected = cur.getAddress();
        cur = cur.getPrevious();
        break;
      }
      nextExpected = cur.getAddress();
      cur = cur.getPrevious();
    }
    if (addSources == null) return null;

    // Phase 2: resolve one operand to a PC-relative code base address and the
    // other to a signed 32-bit load from a PP Int32 TypedData table.
    Address codeBase = null;
    TypedTable table = null;
    var pendingBaseRegs = new HashMap<Register, Long>();
    pendingBaseRegs.put(addSources[0], 0L);
    pendingBaseRegs.put(addSources[1], 0L);
    var offsetRegs = new HashSet<Register>();
    offsetRegs.add(addSources[0]);
    offsetRegs.add(addSources[1]);
    var tableAddrRegs = new HashSet<Register>();

    for (; step < MAX_BACKWARD_STEPS && cur != null
        && nextExpected.equals(cur.getFallThrough())
        && body.contains(cur.getAddress())
        && !hasBranchEntry(refs, nextExpected); step++) {
      if (cur.getFlowType().isCall() || cur.getFlowType().isJump()
          || cur.getFlowType().isTerminal()) break;

      // Check PC-relative code base (ADR / ADRP+ADD on ARM64, LEA [RIP+disp] on x64).
      if (codeBase == null) {
        for (var entry : List.copyOf(pendingBaseRegs.entrySet())) {
          Register reg = entry.getKey();
          if (!definesBase(cur, reg)) continue;
          Address pcRel = extractPcRelativeAddress(program, cur, arch);
          if (pcRel != null) {
            codeBase = pcRel.add(entry.getValue());
            pendingBaseRegs.clear();
            offsetRegs.remove(reg);
            break;
          }
          Long imm = extractAddImmediate(cur, reg, arch);
          if (imm != null) {
            pendingBaseRegs.put(reg, entry.getValue() + imm);
          } else {
            pendingBaseRegs.remove(reg);
          }
        }
      }

      // Check signed 32-bit offset load (`ldursw`/`ldrsw` on ARM64, `MOVSXD` on x64).
      if (table == null) {
        boolean handledOffsetLoad = false;
        for (Register reg : List.copyOf(offsetRegs)) {
          if (!definesBase(cur, reg)) continue;
          var memBases = extractSigned32LoadBases(cur, reg, arch);
          offsetRegs.remove(reg);
          if (memBases != null && !memBases.isEmpty()) {
            tableAddrRegs.addAll(memBases);
            handledOffsetLoad = true;
          }
        }
        // Check address computation / PP TypedData load for tableAddrRegs (on earlier instructions).
        if (!handledOffsetLoad) {
          for (Register reg : List.copyOf(tableAddrRegs)) {
            if (!definesBase(cur, reg)) continue;
            TypedTable found = resolveInt32TypedData(program, cur.getAddress());
            if (found != null) {
              table = found;
              tableAddrRegs.clear();
              break;
            }
            var expanded = extractAddressAddBases(cur, reg, arch);
            tableAddrRegs.remove(reg);
            if (expanded != null) {
              tableAddrRegs.addAll(expanded);
            }
          }
        }
      }

      if (codeBase != null && table != null) break;
      nextExpected = cur.getAddress();
      cur = cur.getPrevious();
    }

    if (codeBase == null || table == null) return null;

    var targets = new ArrayList<Address>(table.length());
    var memory = program.getMemory();
    for (int i = 0; i < table.length(); i++) {
      int signedOffset;
      try {
        signedOffset = memory.getInt(table.dataAddress().add((long) i * 4L));
      } catch (MemoryAccessException e) {
        return null;
      }
      Address target = codeBase.add(signedOffset);
      if (!arch.aligned(target.getOffset()) || !region.contains(target)) {
        return null;
      }
      targets.add(target);
    }
    return targets.isEmpty() ? null : targets;
  }

  private static boolean hasBranchEntry(ghidra.program.model.symbol.ReferenceManager refs, Address at) {
    for (var ref : refs.getReferencesTo(at)) {
      if (ref.getReferenceType().isFlow() && !ref.getReferenceType().isFallthrough()) {
        return true;
      }
    }
    return false;
  }

  private static Register jumpTargetRegister(Instruction branch, DartTarget arch) {
    String m = branch.getMnemonicString();
    if (arch == DartTarget.ARM64 && "br".equalsIgnoreCase(m)) {
      return branch.getRegister(0);
    }
    if (arch == DartTarget.X64 && "JMP".equalsIgnoreCase(m)) {
      return branch.getRegister(0);
    }
    return null;
  }

  private static boolean definesBase(Instruction ins, Register targetBase) {
    for (var obj : ins.getResultObjects()) {
      if (obj instanceof Register r && r.getBaseRegister().equals(targetBase)) {
        return true;
      }
    }
    return false;
  }

  private static Register[] extractAddSources(Instruction ins, Register dstBase, DartTarget arch) {
    String m = ins.getMnemonicString();
    if (arch == DartTarget.ARM64 && "add".equalsIgnoreCase(m) && ins.getNumOperands() == 3) {
      var r0 = ins.getRegister(0);
      var r1 = ins.getRegister(1);
      var r2 = ins.getRegister(2);
      if (r0 != null && r1 != null && r2 != null && r0.getBaseRegister().equals(dstBase)) {
        return new Register[] {r1.getBaseRegister(), r2.getBaseRegister()};
      }
    }
    if (arch == DartTarget.X64 && "ADD".equalsIgnoreCase(m) && ins.getNumOperands() == 2) {
      var r0 = ins.getRegister(0);
      var r1 = ins.getRegister(1);
      if (r0 != null && r1 != null && r0.getBaseRegister().equals(dstBase)) {
        return new Register[] {r0.getBaseRegister(), r1.getBaseRegister()};
      }
    }
    return null;
  }

  private static Address extractPcRelativeAddress(Program program, Instruction ins, DartTarget arch) {
    String m = ins.getMnemonicString();
    if (arch == DartTarget.ARM64 && ("adr".equalsIgnoreCase(m) || "adrp".equalsIgnoreCase(m))) {
      Address addr = ins.getAddress(1);
      if (addr != null) return addr;
      var primary = ins.getPrimaryReference(1);
      if (primary != null && primary.getToAddress().isMemoryAddress()) {
        return primary.getToAddress();
      }
      var scalar = ins.getScalar(1);
      if (scalar != null) {
        return ins.getAddress().getAddressSpace().getAddress(scalar.getUnsignedValue());
      }
    }
    if (arch == DartTarget.X64 && "LEA".equalsIgnoreCase(m)) {
      Address addr = ins.getAddress(1);
      if (addr != null) return addr;
      var primary = ins.getPrimaryReference(1);
      if (primary != null && primary.getToAddress().isMemoryAddress()) {
        return primary.getToAddress();
      }
      var scalar = ins.getScalar(1);
      if (scalar != null) {
        return ins.getAddress().getAddressSpace().getAddress(scalar.getUnsignedValue());
      }
      for (var op : ins.getPcode()) {
        if (op.getOpcode() == PcodeOp.COPY && op.getInput(0).isConstant()) {
          return ins.getAddress().getAddressSpace().getAddress(op.getInput(0).getOffset());
        }
      }
    }
    return null;
  }

  private static Long extractAddImmediate(Instruction ins, Register dstBase, DartTarget arch) {
    String m = ins.getMnemonicString();
    if (arch == DartTarget.ARM64 && "add".equalsIgnoreCase(m) && ins.getNumOperands() == 3) {
      var r0 = ins.getRegister(0);
      var r1 = ins.getRegister(1);
      var imm = ins.getScalar(2);
      if (r0 != null && r1 != null && imm != null
          && r0.getBaseRegister().equals(dstBase) && r1.getBaseRegister().equals(dstBase)) {
        return imm.getSignedValue();
      }
    }
    return null;
  }

  private static Set<Register> extractSigned32LoadBases(Instruction ins, Register dstBase, DartTarget arch) {
    String m = ins.getMnemonicString();
    if (arch == DartTarget.ARM64
        && ("ldursw".equalsIgnoreCase(m) || "ldrsw".equalsIgnoreCase(m))) {
      var r0 = ins.getRegister(0);
      if (r0 == null || !r0.getBaseRegister().equals(dstBase)) return null;
      return collectOperandBaseRegs(ins.getOpObjects(1));
    }
    if (arch == DartTarget.X64 && "MOVSXD".equalsIgnoreCase(m)) {
      var r0 = ins.getRegister(0);
      if (r0 == null || !r0.getBaseRegister().equals(dstBase)) return null;
      return collectOperandBaseRegs(ins.getOpObjects(1));
    }
    return null;
  }

  private static Set<Register> extractAddressAddBases(Instruction ins, Register dstBase, DartTarget arch) {
    String m = ins.getMnemonicString();
    if (arch == DartTarget.ARM64 && "add".equalsIgnoreCase(m) && ins.getNumOperands() >= 3) {
      var r0 = ins.getRegister(0);
      if (r0 == null || !r0.getBaseRegister().equals(dstBase)) return null;
      var bases = new HashSet<Register>();
      for (int i = 1; i < ins.getNumOperands(); i++) {
        bases.addAll(collectOperandBaseRegs(ins.getOpObjects(i)));
      }
      return bases.isEmpty() ? null : bases;
    }
    if (arch == DartTarget.X64 && ("ADD".equalsIgnoreCase(m) || "LEA".equalsIgnoreCase(m))) {
      var r0 = ins.getRegister(0);
      if (r0 == null || !r0.getBaseRegister().equals(dstBase)) return null;
      var bases = new HashSet<Register>();
      if ("ADD".equalsIgnoreCase(m)) bases.add(dstBase);
      bases.addAll(collectOperandBaseRegs(ins.getOpObjects(1)));
      return bases.isEmpty() ? null : bases;
    }
    return null;
  }

  private static Set<Register> collectOperandBaseRegs(Object[] objects) {
    var regs = new HashSet<Register>();
    if (objects == null) return regs;
    for (Object obj : objects) {
      if (obj instanceof Register r) {
        regs.add(r.getBaseRegister());
      } else if (obj instanceof Scalar) {
        // Ignore displacement / scale constants.
      }
    }
    return regs;
  }

  private static TypedTable resolveInt32TypedData(Program program, Address loadSite) {
    var info = DartPoolValues.resolve(program, loadSite);
    if (info == null || !info.stable() || info.kind() != DartPoolValues.Kind.TYPED_DATA
        || info.fileTarget() == null || info.targetRecord() == null) {
      return null;
    }
    var facts = program.getUsrPropertyManager().getStringPropertyMap(DartObjectGraph.FACTS);
    if (facts == null) return null;
    String raw = facts.getString(info.targetRecord());
    if (raw == null) return null;
    try {
      var obj = JsonParser.parseString(raw).getAsJsonObject();
      var scalars = DartObjectFacts.serializedScalars(obj);
      if (scalars == null || scalars.size() < 2) return null;
      long len = scalars.get(0).getAsLong();
      long elemSize = scalars.get(1).getAsLong();
      if (elemSize != 4 || len < 2 || len > MAX_TABLE_ENTRIES) return null;
      return new TypedTable(info.fileTarget(), (int) len);
    } catch (RuntimeException e) {
      return null;
    }
  }
}
