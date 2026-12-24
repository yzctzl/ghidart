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
import ghidra.program.model.symbol.Reference;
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
  private static final String JUMPS_PROP = "ghidart.L1.jumps.v1";

  private DartSwitchTables() {}

  /** Find all validated Dart TypedData switch jump tables inside {@code body}. */
  static Map<Address, Set<Address>> findInBody(Program program, AddressSetView body,
      AddressSetView region, TaskMonitor monitor) throws CancelledException {
    var result = new LinkedHashMap<Address, Set<Address>>();
    var arch = DartTarget.of(program);
    if (arch == null || body == null || body.isEmpty()) return result;
    Address minEntry = body.getMinAddress();
    for (var ins : program.getListing().getInstructions(body, true)) {
      monitor.checkCancelled();
      if (!ins.getFlowType().isJump() || !ins.getFlowType().isComputed()) continue;
      var targets = resolveTargets(program, body, minEntry, ins, region, arch);
      if (targets != null && !targets.isEmpty()) {
        result.put(ins.getAddress(), new LinkedHashSet<>(targets));
      }
    }
    return result;
  }

  /**
   * Recover Dart TypedData switch jump tables for existing functions (including
   * already-imported L2/L1 databases) before ABI analysis skips incomplete CFGs.
   * Newly disassembled case blocks are immediately linked against the persisted
   * PP slot table so switch-arm constants lift without requiring a full re-import.
   */
  static int recoverForFunctions(Program program, List<Function> functions, TaskMonitor monitor)
      throws CancelledException {
    var arch = DartTarget.of(program);
    if (arch == null || functions == null || functions.isEmpty()) return 0;
    var execRegion = program.getMemory().getExecuteSet()
        .intersect(program.getMemory().getLoadedAndInitializedAddressSet());
    int recovered = 0;
    for (var function : functions) {
      monitor.checkCancelled();
      if (function == null || function.isExternal() || function.isThunk()) continue;
      var allowed = payloadRegionForFunction(program, function, execRegion);
      int count = recoverForFunction(program, function, allowed, arch, monitor);
      if (count > 0) {
        recovered += count;
        DartPoolReferences.linkFunctionPoolAccesses(program, function, monitor);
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
    var execRegion = program.getMemory().getExecuteSet()
        .intersect(program.getMemory().getLoadedAndInitializedAddressSet());
    var fm = program.getFunctionManager();
    var seen = new HashSet<Address>();
    var expandedRanges = new ArrayList<DartPoolReferences.Range>();
    for (var range : ranges) {
      monitor.checkCancelled();
      var fn = fm.getFunctionAt(range.start());
      if (fn == null || fn.isExternal() || fn.isThunk() || !seen.add(fn.getEntryPoint())) continue;
      var allowed = new AddressSet(range.start(), range.end()).intersect(execRegion);
      if (recoverForFunction(program, fn, allowed, arch, monitor) > 0) {
        for (var r : fn.getBody().getAddressRanges()) {
          expandedRanges.add(new DartPoolReferences.Range(r.getMinAddress(), r.getMaxAddress()));
        }
      }
    }
    return expandedRanges;
  }

  /**
   * Unified switch-recovery and body-expansion pipeline for a single function.
   * Guarantees atomic rollback if body expansion collides with another function,
   * and never clears {@code INCOMPLETE_TAG} unless all targets are inside the
   * function body and no unresolved computed jumps remain.
   */
  private static int recoverForFunction(Program program, Function function,
      AddressSetView allowedRegion, DartTarget arch, TaskMonitor monitor)
      throws CancelledException {
    if (allowedRegion == null || allowedRegion.isEmpty()) return 0;
    int recovered = 0;
    boolean changed = false;
    for (var ins : program.getListing().getInstructions(function.getBody(), true)) {
      monitor.checkCancelled();
      if (!ins.getFlowType().isJump() || !ins.getFlowType().isComputed()) continue;
      boolean hasFlows = ins.getFlows().length != 0;
      boolean hasOverride = hasJumpTableOverride(program, function, ins.getAddress());
      if (hasFlows && hasOverride) continue;
      var targets = resolveTargets(program, function.getBody(), function.getEntryPoint(),
          ins, allowedRegion, arch);
      if (targets == null || targets.isEmpty()) continue;

      var addedRefs = List.<Reference>of();
      if (!hasFlows) {
        addedRefs = installJumpTargets(program, function, ins.getAddress(),
            new LinkedHashSet<>(targets), allowedRegion, monitor);
        if (addedRefs == null) continue;
      }

      if (!expandFunctionBody(program, function, targets, allowedRegion, monitor)) {
        // Roll back any COMPUTED_JUMP references we added if the expanded body
        // collides with another function or does not cover all targets.
        rollbackJumpTargets(program, ins.getAddress(), addedRefs);
        continue;
      }
      if (!hasOverride) {
        installJumpTableOverride(function, ins.getAddress(), targets);
      }
      recovered++;
      changed = true;
    }
    if (changed && DartFunctionAnalyzer.incomplete(function)
        && !hasUnresolvedIndirectJump(program, function)) {
      function.removeTag(DartFunctionAnalyzer.INCOMPLETE_TAG);
    }
    return recovered;
  }

  /**
   * Bound an existing function's allowed switch-target region to its contiguous
   * code payload window {@code [entry, nextFunctionInSameBlock - 1]} rather than
   * the entire executable image.
   */
  private static AddressSetView payloadRegionForFunction(Program program, Function function,
      AddressSetView execRegion) {
    Address entry = function.getEntryPoint();
    var block = program.getMemory().getBlock(entry);
    if (block == null) return new AddressSet();
    Address end = block.getEnd();
    var it = program.getFunctionManager().getFunctions(entry, true);
    while (it.hasNext()) {
      var next = it.next();
      Address nextEntry = next.getEntryPoint();
      if (nextEntry.compareTo(entry) <= 0) continue;
      if (nextEntry.compareTo(end) <= 0) {
        end = nextEntry.previous();
      }
      break;
    }
    if (end.compareTo(entry) < 0) return new AddressSet();
    return new AddressSet(entry, end).intersect(execRegion);
  }

  private static boolean expandFunctionBody(Program program, Function function,
      List<Address> targets, AddressSetView allowedRegion, TaskMonitor monitor)
      throws CancelledException {
    var expanded = CreateFunctionCmd.getFunctionBody(program, function.getEntryPoint(), false, monitor);
    if (expanded == null || expanded.isEmpty()) return false;
    for (var target : targets) {
      if (!expanded.contains(target)) return false;
    }
    var existingBody = function.getBody();
    var newlyAdded = expanded.subtract(existingBody);
    if (!allowedRegion.contains(newlyAdded)) return false;
    // Union with existingBody so previously repaired L2 exception-handler blocks
    // unreachable via normal CFG edges are never dropped during switch expansion.
    var merged = new AddressSet(existingBody);
    merged.add(expanded);
    try {
      function.setBody(merged);
    } catch (OverlappingFunctionException e) {
      return false;
    }
    var body = function.getBody();
    for (var target : targets) {
      if (!body.contains(target)) return false;
    }
    return true;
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

  private static List<Reference> installJumpTargets(Program program, Function function,
      Address branch, Set<Address> targets, AddressSetView region, TaskMonitor monitor)
      throws CancelledException {
    var destinations = new AddressSet();
    for (var target : targets) {
      var owner = program.getFunctionManager().getFunctionContaining(target);
      if (owner != null && !owner.getEntryPoint().equals(function.getEntryPoint())) {
        return null;
      }
      destinations.add(target);
    }
    var decode = new DisassembleCommand(destinations, region, true);
    decode.enableCodeAnalysis(false);
    decode.applyTo(program, monitor);
    monitor.checkCancelled();
    for (var target : targets) {
      if (program.getListing().getInstructionAt(target) == null) return null;
    }
    var refs = program.getReferenceManager();
    var added = new ArrayList<Reference>();
    for (var target : targets) {
      if (refs.getReference(branch, target, -1) == null) {
        added.add(refs.addMemoryReference(branch, target,
            RefType.COMPUTED_JUMP, SourceType.ANALYSIS, -1));
      }
    }
    if (!added.isEmpty()) {
      var property = program.getUsrPropertyManager().getStringPropertyMap(JUMPS_PROP);
      if (property == null) {
        try {
          property = program.getUsrPropertyManager().createStringPropertyMap(JUMPS_PROP);
        } catch (DuplicateNameException e) {
          throw new IllegalStateException(e);
        }
      }
      property.add(branch, String.join(";",
          added.stream().map(r -> r.getToAddress().toString()).toList()));
    }
    return added;
  }

  private static void rollbackJumpTargets(Program program, Address branch, List<Reference> added) {
    if (added == null || added.isEmpty()) return;
    var refs = program.getReferenceManager();
    for (var ref : added) {
      refs.delete(ref);
    }
    var property = program.getUsrPropertyManager().getStringPropertyMap(JUMPS_PROP);
    if (property != null) {
      property.remove(branch);
    }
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
      Address entryPoint, Instruction branch, AddressSetView region, DartTarget arch) {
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
    if (!region.contains(codeBase)) return null;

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
      if (entryPoint != null && target.compareTo(entryPoint) < 0) {
        return null;
      }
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

  /**
   * Validate Dart's tagged TypedData payload displacement ({@code data_offset() - kHeapObjectTag},
   * e.g. {@code 0x17} on 64-bit, {@code 0x0f} on compressed/32-bit) and optional index scale.
   */
  private static boolean isValidTypedDataPayloadDisp(long disp) {
    return disp >= 0x07L && disp <= 0x20L && (disp & 1L) == 1L;
  }

  private static Set<Register> extractSigned32LoadBases(Instruction ins, Register dstBase, DartTarget arch) {
    String m = ins.getMnemonicString();
    if (arch == DartTarget.ARM64
        && ("ldursw".equalsIgnoreCase(m) || "ldrsw".equalsIgnoreCase(m))) {
      var r0 = ins.getRegister(0);
      if (r0 == null || !r0.getBaseRegister().equals(dstBase)) return null;
      var objects = ins.getOpObjects(1);
      if (objects == null) return null;
      boolean sawValidDisp = false;
      var regs = new HashSet<Register>();
      for (Object obj : objects) {
        if (obj instanceof Register r) {
          regs.add(r.getBaseRegister());
        } else if (obj instanceof Scalar s) {
          long v = s.getSignedValue();
          if (isValidTypedDataPayloadDisp(v)) {
            sawValidDisp = true;
          } else {
            return null;
          }
        }
      }
      return sawValidDisp && !regs.isEmpty() ? regs : null;
    }
    if (arch == DartTarget.X64 && "MOVSXD".equalsIgnoreCase(m)) {
      var r0 = ins.getRegister(0);
      if (r0 == null || !r0.getBaseRegister().equals(dstBase)) return null;
      var objects = ins.getOpObjects(1);
      if (objects == null) return null;
      boolean sawValidDisp = false;
      var regs = new HashSet<Register>();
      for (Object obj : objects) {
        if (obj instanceof Register r) {
          regs.add(r.getBaseRegister());
        } else if (obj instanceof Scalar s) {
          long v = s.getSignedValue();
          if (isValidTypedDataPayloadDisp(v)) {
            sawValidDisp = true;
          } else if (v != 2L && v != 4L) {
            // Only Smi (*2) or unboxed int (*4) element scaling is valid for Int32 TypedData.
            return null;
          }
        }
      }
      return sawValidDisp && !regs.isEmpty() ? regs : null;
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
        var objects = ins.getOpObjects(i);
        if (objects == null) continue;
        for (Object obj : objects) {
          if (obj instanceof Register r) {
            bases.add(r.getBaseRegister());
          } else if (obj instanceof Scalar s) {
            long shift = s.getSignedValue();
            // ARM64 IndirectGotoInstr emits `add tmp, table, idx, lsl #1` (Smi) or `#2` (unboxed).
            if (shift != 1L && shift != 2L) return null;
          }
        }
      }
      return bases.size() >= 2 ? bases : null;
    }
    if (arch == DartTarget.X64 && ("ADD".equalsIgnoreCase(m) || "LEA".equalsIgnoreCase(m))) {
      var r0 = ins.getRegister(0);
      if (r0 == null || !r0.getBaseRegister().equals(dstBase)) return null;
      var bases = new HashSet<Register>();
      if ("ADD".equalsIgnoreCase(m)) bases.add(dstBase);
      var objects = ins.getOpObjects(1);
      if (objects != null) {
        for (Object obj : objects) {
          if (obj instanceof Register r) {
            bases.add(r.getBaseRegister());
          } else if (obj instanceof Scalar s) {
            long v = s.getSignedValue();
            if (v != 2L && v != 4L) return null;
          }
        }
      }
      return bases.size() >= 2 ? bases : null;
    }
    return null;
  }

  /**
   * Verify that the PP slot holds an immutable internal {@code Int32List}
   * ({@code kTypedDataInt32ArrayCid = typedDataInt8ArrayCid + 5 * typedDataCidStride}),
   * rejecting {@code Uint32List}, {@code Float32List}, views, and external arrays.
   */
  private static TypedTable resolveInt32TypedData(Program program, Address loadSite) {
    var info = DartPoolValues.resolve(program, loadSite);
    if (info == null || !info.stable() || info.kind() != DartPoolValues.Kind.TYPED_DATA
        || info.fileTarget() == null || info.targetRecord() == null) {
      return null;
    }
    var objectFacts = DartObjectFacts.open(program);
    if (objectFacts == null) return null;
    var obj = objectFacts.jsonAt(info.targetRecord());
    if (obj == null) return null;
    var cids = objectFacts.cidsFor(info.targetRecord());
    Integer int8Cid = cids.get("typedDataInt8ArrayCid");
    Integer stride = cids.get("typedDataCidStride");
    if (int8Cid == null || int8Cid <= 0 || stride == null || stride <= 0) {
      return null;
    }
    int cid = DartObjectFacts.serializedCid(obj);
    int int32ArrayCid = int8Cid + 5 * stride;
    if (cid != int32ArrayCid) return null;
    var scalars = DartObjectFacts.serializedScalars(obj);
    if (scalars == null || scalars.size() < 2) return null;
    long len = scalars.get(0).getAsLong();
    long elemSize = scalars.get(1).getAsLong();
    if (elemSize != 4 || len < 2 || len > MAX_TABLE_ENTRIES) return null;
    return new TypedTable(info.fileTarget(), (int) len);
  }
}
