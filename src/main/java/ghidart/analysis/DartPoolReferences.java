package ghidart.analysis;

import ghidart.snapshot.DartClusterParser;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import java.io.IOException;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/** Resolve native PP accesses to validated slots without decompiling the application.
 *
 * FullAOT's ObjectStore identifies the global pool; that identity is never inferred
 * from an offset alone. Bounded FullAOT instruction payloads with no explicit PP
 * writes are eligible, including payloads whose Code object was discarded by the
 * serializer. Small raw P-code expressions are evaluated within a straight-line block;
 * joins, calls and unresolved definitions discard scratch values. Loads are not
 * folded: a direct data xref denotes the serialized initial slot value, including
 * patchable slots, rather than a claim about its value after runtime mutation.
 */
public final class DartPoolReferences {
  public record Range(Address start, Address end) {}

  /** Narrow input for both PP publication and native access scanning.
   * No reader, generation selection or transaction management lives here.
   */
  public interface Source {
    String scope();
    DartClusterParser.Result objects();
    List<Range> ranges();
    Map<Integer, Address> fileTargets(Program program) throws IOException;
  }

  @FunctionalInterface
  public interface Access {
    boolean link(Address site, long offset, RefType type);
  }

  private enum ValueKind { CONSTANT, PP, CODE_OBJECT, CODE_ENTRY }
  private record Key(Address address, int size) {}
  private record Value(ValueKind kind, long offset, Address target) {
    static Value constant(long value) { return new Value(ValueKind.CONSTANT, value, null); }
    static Value pp(long offset) { return new Value(ValueKind.PP, offset, null); }
    static Value codeObject(Address target, long offset) { return new Value(ValueKind.CODE_OBJECT, offset, target); }
    static Value codeEntry(Address target) { return new Value(ValueKind.CODE_ENTRY, 0, target); }
  }

  public static int publish(Program program, Source snapshot, Address anchor,
      TaskMonitor monitor) throws CancelledException, IOException {
    var objects = snapshot.objects();
    Integer pool = objects.roots.references().get("object_store.global_object_pool");
    if (pool == null || objects.globalPool().isEmpty()) return 0;
    var destinations = snapshot.fileTargets(program);
    var codeRefs = new java.util.HashSet<Integer>();
    for (var code : objects.codes) codeRefs.add(code.refId);
    var facts = program.getUsrPropertyManager().getStringPropertyMap(ghidart.snapshot.DartObjectGraph.FACTS);
    var slots = new HashMap<Long, Address>();
    var entries = new HashMap<Long, DartClusterParser.PoolEntry>();
    var stableCodeTargets = new HashMap<Long, Address>();
    long position = objects.header.numObjects + 1L;
    for (var entry : objects.imagePoolEntries()) {
      Address slotAddr = anchor.add(position * 8);
      if (entry.poolRef == pool) {
        long offset = entry.byteOffsetFromUntaggedPool();
        slots.put(offset, slotAddr);
        entries.put(offset, entry);
        if (entry.kind == DartClusterParser.PoolEntryKind.TAGGED
            && !entry.isPatchable(objects.profile)
            && entry.bits == entry.stableTaggedBits(objects.profile)) {
          Address target = codeRefs.contains(entry.refId)
              ? destinations.get(entry.refId)
              : resolveStableCodeTarget(program, facts, slotAddr);
          if (target != null && program.getFunctionManager().getFunctionAt(target) != null) {
            stableCodeTargets.put(offset, target);
          }
        }
      }
      position++;
    }
    if (!"vm".equals(snapshot.scope())) {
      ghidart.listing.DartSlotViews.clearAnalysisPoolAccesses(program, monitor);
    }
    Access access = (site, offset, type) -> {
      Address target = slots.get(offset);
      if (target == null) return false;
      ghidart.snapshot.DartObjectGraph.link(program, site, target, type);
      ghidart.listing.DartSlotViews.access(program, site, target, type);
      ghidart.importer.B4aFacts.annotatePoolSlot(program, site, target, offset);
      var entry = entries.get(offset);
      if (type == RefType.READ && entry.kind == DartClusterParser.PoolEntryKind.TAGGED) {
        var destination = destinations.get(entry.refId);
        if (destination != null) {
          program.getReferenceManager().addMemoryReference(site, destination,
              RefType.DATA, SourceType.ANALYSIS, -1);
        }
      }
      return true;
    };
    int links = scan(program, snapshot.ranges(), access, stableCodeTargets, monitor);
    var expandedSwitchRanges = DartSwitchTables.recoverForRanges(program, snapshot.ranges(), monitor);
    if (!expandedSwitchRanges.isEmpty()) {
      links += scan(program, expandedSwitchRanges, access, stableCodeTargets, monitor);
    }
    return links;
  }

  /** Resolve a non-patchable PP slot pointing either to a VM-/isolate-scope
   * Code object (`Code.entry_point_` at +7) or to a stable AbstractType whose
   * `type_test_stub_` (`type.refs[0]` at +7) has a single executable Function
   * entry in this image. Follows the one-hop cross-scope bridge when needed.
   */
  private static Address resolveStableCodeTarget(Program program,
      ghidra.program.model.util.StringPropertyMap facts, Address slotAddr) {
    if (facts == null) return null;
    Address resolved = null;
    for (var edge : ghidart.snapshot.DartObjectGraph.from(program, slotAddr)) {
      if (edge.getReferenceType() != RefType.DATA) continue;
      Address obj = followBridge(program, facts, edge.getToAddress());
      String raw = obj == null ? null : facts.getString(obj);
      if (raw == null) continue;
      Address entry = null;
      if (raw.contains("\"kind\":\"Code\"")) {
        entry = codeEntryTarget(program, obj);
      } else if (raw.contains("\"type\":") && raw.contains("\"refs\":[")) {
        entry = abstractTypeStubTarget(program, facts, obj, raw);
      }
      if (entry == null) continue;
      if (resolved != null && !resolved.equals(entry)) return null;
      resolved = entry;
    }
    return resolved;
  }

  private static Address followBridge(Program program,
      ghidra.program.model.util.StringPropertyMap facts, Address obj) {
    if (facts.getString(obj) != null) return obj;
    Address bridged = null;
    for (var bridge : ghidart.snapshot.DartObjectGraph.from(program, obj)) {
      if (bridge.getReferenceType() != RefType.DATA) continue;
      if (bridged != null && !bridged.equals(bridge.getToAddress())) return null;
      bridged = bridge.getToAddress();
    }
    return bridged;
  }

  private static Address codeEntryTarget(Program program, Address codeObj) {
    Address resolved = null;
    for (var codeEdge : ghidart.snapshot.DartObjectGraph.from(program, codeObj)) {
      Address entry = codeEdge.getToAddress();
      if (program.getFunctionManager().getFunctionAt(entry) == null) continue;
      if (resolved != null && !resolved.equals(entry)) return null;
      resolved = entry;
    }
    return resolved;
  }

  private static Address abstractTypeStubTarget(Program program,
      ghidra.program.model.util.StringPropertyMap facts, Address typeObj, String raw) {
    try {
      var root = com.google.gson.JsonParser.parseString(raw).getAsJsonObject();
      var type = root.getAsJsonObject("type");
      if (type == null || !type.has("refId") || !type.has("refs")) return null;
      var refs = type.getAsJsonArray("refs");
      if (refs == null || refs.isEmpty()) return null;
      int selfRef = type.get("refId").getAsInt();
      int stubRef = refs.get(0).getAsInt();
      if (stubRef <= 0) return null;
      Address stubAddr = followBridge(program, facts, typeObj.add((long) (stubRef - selfRef) * 8L));
      if (stubAddr == null) return null;
      String stubRaw = facts.getString(stubAddr);
      if (stubRaw == null || !stubRaw.contains("\"kind\":\"Code\"")) return null;
      return codeEntryTarget(program, stubAddr);
    } catch (RuntimeException e) {
      return null;
    }
  }

  private static final String CODE_CALL_OVERRIDES = "ghidart.codeCallOverrides.v1";

  /** On-demand PP reference linking for a single function (e.g. newly decoded
   * switch-table case blocks in an already-imported database), using the
   * persisted {@code DartSlots_PP} overlay without re-parsing the snapshot.
   */
  static int linkFunctionPoolAccesses(Program program,
      ghidra.program.model.listing.Function function, TaskMonitor monitor)
      throws CancelledException {
    var ppBlock = program.getMemory().getBlock("DartSlots_PP");
    if (ppBlock == null || function == null) return 0;
    var ranges = new java.util.ArrayList<Range>();
    for (var r : function.getBody().getAddressRanges()) {
      ranges.add(new Range(r.getMinAddress(), r.getMaxAddress()));
    }
    if (ranges.isEmpty()) return 0;
    Access access = (site, offset, type) -> {
      if (offset < 0 || offset >= ppBlock.getSize()) return false;
      Address model = ppBlock.getStart().add(offset);
      Address slotRecord = ghidart.snapshot.DartObjectGraph.slotPeer(program, model);
      if (slotRecord == null) return false;
      ghidart.snapshot.DartObjectGraph.link(program, site, slotRecord, type);
      ghidart.listing.DartSlotViews.access(program, site, slotRecord, type);
      ghidart.importer.B4aFacts.annotatePoolSlot(program, site, slotRecord, offset);
      if (type == RefType.READ) {
        var info = ghidart.snapshot.DartPoolValues.describeSlotRecord(program, slotRecord);
        if (info != null && info.fileTarget() != null) {
          program.getReferenceManager().addMemoryReference(site, info.fileTarget(),
              RefType.DATA, SourceType.ANALYSIS, -1);
        }
      }
      return true;
    };
    return scan(program, ranges, access, Map.of(), monitor);
  }

  /** On-demand recovery of non-patchable PP Code.entry_point_ (+7) indirect
   * calls using the exact same forward straight-line P-code evaluator as
   * {@link #scan}, so creation and revocation always share identical evidence.
   * Preserves user and non-owned call references, and revokes stale
   * plugin-owned overrides only when forward evidence is absent.
   */
  static int recoverIndirectCodeCalls(Program program,
      List<ghidra.program.model.listing.Function> callers, TaskMonitor monitor)
      throws CancelledException {
    var facts = program.getUsrPropertyManager().getStringPropertyMap(ghidart.snapshot.DartObjectGraph.FACTS);
    var listing = program.getListing();
    int added = 0;
    for (var caller : callers) {
      monitor.checkCancelled();
      if (caller == null || caller.isExternal() || caller.isThunk()) continue;
      var proved = facts == null ? Map.<Address, Address>of()
          : resolveCodeCallTargetsInFunction(program, facts, caller, monitor);
      for (var ins : listing.getInstructions(caller.getBody(), true)) {
        monitor.checkCancelled();
        if (!ins.getFlowType().isCall() || !ins.getFlowType().isComputed()) continue;
        Address target = proved.get(ins.getAddress());
        if (target != null) {
          if (installCodeCallOverride(program, ins.getAddress(), target)) added++;
        } else {
          revokeCodeCallOverride(program, ins.getAddress());
        }
      }
    }
    return added;
  }

  /** Forward straight-line P-code evaluation over a single function's body,
   * matching {@link #scan}'s exact basic-block and {@code CODE_OBJECT -> +7 ->
   * CODE_ENTRY -> CALLIND} semantics using persisted {@code DartObjectGraph}
   * PP read edges.
   */
  private static Map<Address, Address> resolveCodeCallTargetsInFunction(Program program,
      ghidra.program.model.util.StringPropertyMap facts,
      ghidra.program.model.listing.Function caller, TaskMonitor monitor)
      throws CancelledException {
    var resolved = new HashMap<Address, Address>();
    var ranges = new java.util.ArrayList<Range>();
    for (var r : caller.getBody().getAddressRanges()) {
      ranges.add(new Range(r.getMinAddress(), r.getMaxAddress()));
    }
    if (ranges.isEmpty()) return resolved;
    AddressSet incomingFlow = incomingFlow(program, ranges, monitor);
    for (var range : ranges) {
      var values = new HashMap<Key, Value>();
      Address previous = null;
      for (var it = program.getListing().getInstructions(range.start(), true); it.hasNext();) {
        var instruction = it.next();
        if (instruction.getAddress().compareTo(range.end()) > 0) break;
        monitor.checkCancelled();
        if (!instruction.getAddress().equals(previous)
            || incomingFlow.contains(instruction.getAddress())) {
          values.clear();
        }
        values.keySet().removeIf(k -> k.address().isUniqueAddress());
        Address poolCodeTarget = stableCodeFromPoolLoad(program, facts, instruction.getAddress());
        for (var op : instruction.getPcode()) {
          if (DartPcodeInjectLibrary.isPoolIdentity(program, op)) continue;
          int opcode = op.getOpcode();
          Value result = null;
          if (opcode == PcodeOp.LOAD) {
            int width = op.getOutput().getSize();
            var address = read(values, op.getInput(1));
            if (width == 8 && poolCodeTarget != null) {
              result = Value.codeObject(poolCodeTarget, 0);
            } else if (width == 8 && address != null
                && address.kind() == ValueKind.CODE_OBJECT && address.offset() == 7) {
              result = Value.codeEntry(address.target());
            }
          } else if (opcode == PcodeOp.CALLIND
              && instruction.getFlowType().isCall() && instruction.getFlowType().isComputed()) {
            var callee = read(values, op.getInput(0));
            if (callee != null && callee.kind() == ValueKind.CODE_ENTRY && callee.target() != null) {
              resolved.put(instruction.getAddress(), callee.target());
            }
          } else {
            result = evaluate(values, op);
          }
          var output = op.getOutput();
          if (output != null) {
            Key key = key(output);
            values.keySet().removeIf(k -> overlap(k, key));
            if (result != null && output.getSize() < 8) {
              result = result.kind() != ValueKind.CONSTANT ? null : Value.constant(
                  result.offset() & ((1L << (output.getSize() * 8)) - 1));
            }
            if (result != null) values.put(key, result);
          }
          if (opcode == PcodeOp.CALL || opcode == PcodeOp.CALLIND
              || opcode == PcodeOp.BRANCH || opcode == PcodeOp.CBRANCH
              || opcode == PcodeOp.BRANCHIND || opcode == PcodeOp.RETURN) {
            values.clear();
          }
        }
        previous = instruction.getFallThrough();
      }
    }
    return resolved;
  }

  private record Plus7EntryLoad(ghidra.program.model.lang.Register baseReg,
      Address loadSite, ghidra.program.model.listing.Instruction before) {}

  private static Plus7EntryLoad findPlus7EntryLoad(Program program,
      ghidra.program.model.listing.Function caller,
      ghidra.program.model.listing.Instruction call, ghidart.target.DartTarget arch) {
    if (arch == ghidart.target.DartTarget.ARM64) {
      if (!"blr".equalsIgnoreCase(call.getMnemonicString())) return null;
      var callReg = call.getRegister(0);
      if (callReg == null) return null;
      var refs = program.getReferenceManager();
      var cur = call.getPrevious();
      Address nextExpected = call.getAddress();
      for (int step = 0; step < 5 && cur != null
          && nextExpected.equals(cur.getFallThrough())
          && caller.getBody().contains(cur.getAddress())
          && !hasBranchEntry(refs, nextExpected); step++) {
        if (definesRegister(cur, callReg)) {
          if (!"ldur".equalsIgnoreCase(cur.getMnemonicString())
              && !"ldr".equalsIgnoreCase(cur.getMnemonicString())) return null;
          if (!callReg.equals(cur.getRegister(0))) return null;
          var base = baseWithDisp(cur.getOpObjects(1), 7L);
          return base == null ? null : new Plus7EntryLoad(base, cur.getAddress(), cur.getPrevious());
        }
        if (cur.getFlowType().isCall() || cur.getFlowType().isJump()
            || cur.getFlowType().isTerminal()) return null;
        nextExpected = cur.getAddress();
        cur = cur.getPrevious();
      }
      return null;
    } else if (arch == ghidart.target.DartTarget.X64) {
      if (!"CALL".equalsIgnoreCase(call.getMnemonicString())) return null;
      var base = baseWithDisp(call.getOpObjects(0), 7L);
      return base == null ? null : new Plus7EntryLoad(base, call.getAddress(), call.getPrevious());
    }
    return null;
  }

  /** Recognize a dynamic inline TypeTestingStub call (e.g. TypeParameter whose
   * concrete AbstractType is loaded from TypeArguments at runtime):
   * {@code ldur/ldr x9, [base, #7]; ...; blr x9} (ARM64) or
   * {@code CALL qword ptr [base + 7]} (x64), accompanied in the local straight-line
   * setup by a PP AbstractType/TypeParameter load into {@code x8/RBX} and a PP
   * cache load into {@code x3/R9}.
   */
  static boolean isInlineTypeTestCall(Program program,
      ghidra.program.model.listing.Function caller,
      ghidra.program.model.listing.Instruction call) {
    if (caller == null || call == null
        || !call.getFlowType().isCall() || !call.getFlowType().isComputed()) return false;
    var arch = ghidart.target.DartTarget.of(program);
    var entryLoad = findPlus7EntryLoad(program, caller, call, arch);
    if (entryLoad == null) return false;
    var dstTypeReg = program.getRegister(arch == ghidart.target.DartTarget.ARM64 ? "x8" : "RBX");
    var cacheReg = program.getRegister(arch == ghidart.target.DartTarget.ARM64 ? "x3" : "R9");
    if (dstTypeReg == null || cacheReg == null) return false;
    var refs = program.getReferenceManager();
    boolean sawType = false;
    boolean sawCache = false;
    var cur = call.getPrevious();
    Address nextExpected = call.getAddress();
    for (int step = 0; step < 8 && cur != null
        && nextExpected.equals(cur.getFallThrough())
        && caller.getBody().contains(cur.getAddress())
        && !hasBranchEntry(refs, nextExpected); step++) {
      if (cur.getFlowType().isCall() || cur.getFlowType().isJump()
          || cur.getFlowType().isTerminal()) break;
      if (!sawType && definesRegister(cur, dstTypeReg)) {
        var info = ghidart.snapshot.DartPoolValues.resolve(program, cur.getAddress());
        if (info == null || !isAbstractTypeKind(info.kind())) return false;
        sawType = true;
      }
      if (!sawCache && definesRegister(cur, cacheReg)) {
        if (!hasPoolRead(program, cur.getAddress())) return false;
        sawCache = true;
      }
      if (sawType && sawCache) return true;
      nextExpected = cur.getAddress();
      cur = cur.getPrevious();
    }
    return false;
  }

  private static boolean isAbstractTypeKind(ghidart.snapshot.DartPoolValues.Kind kind) {
    return kind == ghidart.snapshot.DartPoolValues.Kind.TYPE
        || kind == ghidart.snapshot.DartPoolValues.Kind.FUNCTION_TYPE
        || kind == ghidart.snapshot.DartPoolValues.Kind.TYPE_PARAM
        || kind == ghidart.snapshot.DartPoolValues.Kind.RECORD_TYPE;
  }

  private static boolean hasPoolRead(Program program, Address site) {
    for (var edge : ghidart.snapshot.DartObjectGraph.from(program, site)) {
      if (edge.getReferenceType() == RefType.READ) return true;
    }
    return false;
  }

  private static ghidra.program.model.lang.Register baseWithDisp(Object[] objects, long expected) {
    ghidra.program.model.lang.Register base = null;
    Long disp = null;
    for (Object obj : objects) {
      if (obj instanceof ghidra.program.model.lang.Register reg) {
        if (base != null) return null;
        base = reg;
      } else if (obj instanceof ghidra.program.model.scalar.Scalar scalar) {
        if (disp != null) return null;
        disp = scalar.getSignedValue();
      } else {
        return null;
      }
    }
    return base != null && Long.valueOf(expected).equals(disp) ? base : null;
  }

  private static boolean definesRegister(ghidra.program.model.listing.Instruction ins,
      ghidra.program.model.lang.Register target) {
    var base = target.getBaseRegister();
    for (Object obj : ins.getResultObjects()) {
      if (obj instanceof ghidra.program.model.lang.Register reg
          && reg.getBaseRegister().equals(base)) return true;
    }
    return false;
  }

  private static Address stableCodeFromPoolLoad(Program program,
      ghidra.program.model.util.StringPropertyMap facts, Address loadSite) {
    Address resolved = null;
    for (var edge : ghidart.snapshot.DartObjectGraph.from(program, loadSite)) {
      if (edge.getReferenceType() != RefType.READ) continue;
      Address slotAddr = edge.getToAddress();
      String raw = facts.getString(slotAddr);
      if (raw == null || !raw.contains("\"kind\":\"TAGGED\"") || !raw.contains("\"patchable\":false")) {
        continue;
      }
      Address target = resolveStableCodeTarget(program, facts, slotAddr);
      if (target == null) continue;
      if (resolved != null && !resolved.equals(target)) return null;
      resolved = target;
    }
    return resolved;
  }

  /** Scan bounded payloads known to use the global PP, regardless of the metadata source. */
  public static int scan(Program program, List<Range> ranges, Access access, TaskMonitor monitor)
      throws CancelledException {
    return scan(program, ranges, access, Map.of(), monitor);
  }

  /** Scan PP accesses and resolve non-patchable Code.entry_point_ (+7) indirect calls. */
  public static int scan(Program program, List<Range> ranges, Access access,
      Map<Long, Address> stableCodeTargets, TaskMonitor monitor) throws CancelledException {
    var base = Value.pp(ghidart.target.DartTarget.of(program).poolTag());
    var pp = program.getRegister("PP");
    var ppKey = new Key(pp.getAddress(), pp.getMinimumByteSize());
    AddressSet incomingFlow = incomingFlow(program, ranges, monitor);
    int references = 0;
    monitor.initialize(ranges.size(), "Linking Dart pool accesses");
    monitor.setIndeterminate(false);
    for (var range : ranges) {
      monitor.checkCancelled();
      monitor.increment();
      Address start = range.start();
      Address end = range.end();
      boolean changesPp = false;
      for (var it = program.getListing().getInstructions(start, true); it.hasNext();) {
        monitor.checkCancelled();
        var instruction = it.next();
        if (instruction.getAddress().compareTo(end) > 0) break;
        for (var op : instruction.getPcode()) {
          var output = op.getOutput();
          if (output != null && output.isRegister() && overlap(key(output), ppKey)) changesPp = true;
        }
      }
      if (changesPp) continue;
      var values = new HashMap<Key, Value>();
      Address previous = null;
      for (var it = program.getListing().getInstructions(start, true); it.hasNext();) {
        var instruction = it.next();
        if (instruction.getAddress().compareTo(end) > 0) break;
        monitor.checkCancelled();
        if (!instruction.getAddress().equals(previous) || incomingFlow.contains(instruction.getAddress())) values.clear();
        values.keySet().removeIf(k -> k.address().isUniqueAddress());
        values.put(ppKey, base);
        for (var op : instruction.getPcode()) {
          if (DartPcodeInjectLibrary.isPoolIdentity(program, op)) continue;
          int opcode = op.getOpcode();
          Value result = null;
          if (opcode == PcodeOp.LOAD || opcode == PcodeOp.STORE) {
            var address = read(values, op.getInput(1));
            int width = opcode == PcodeOp.LOAD ? op.getOutput().getSize() : op.getInput(2).getSize();
            RefType type = opcode == PcodeOp.LOAD ? RefType.READ : RefType.WRITE;
            if (address != null && address.kind() == ValueKind.PP && width == 8) {
              if (access.link(instruction.getAddress(), address.offset(), type)) references++;
              if (opcode == PcodeOp.LOAD) {
                Address codeTarget = stableCodeTargets.get(address.offset());
                if (codeTarget != null) result = Value.codeObject(codeTarget, 0);
              }
            } else if (opcode == PcodeOp.LOAD && width == 8 && address != null
                && address.kind() == ValueKind.CODE_OBJECT && address.offset() == 7) {
              // UntaggedCode::entry_point_ is at untagged +8 (+7 from tagged Code pointer).
              result = Value.codeEntry(address.target());
            }
          } else if (opcode == PcodeOp.CALLIND
              && instruction.getFlowType().isCall() && instruction.getFlowType().isComputed()) {
            var callee = read(values, op.getInput(0));
            if (callee != null && callee.kind() == ValueKind.CODE_ENTRY && callee.target() != null
                && installCodeCallOverride(program, instruction.getAddress(), callee.target())) {
              references++;
            }
          } else {
            result = evaluate(values, op);
          }
          var output = op.getOutput();
          if (output != null) {
            Key key = key(output);
            values.keySet().removeIf(k -> overlap(k, key));
            if (result != null && output.getSize() < 8) {
              result = result.kind() != ValueKind.CONSTANT ? null : Value.constant(
                  result.offset() & ((1L << (output.getSize() * 8)) - 1));
            }
            if (result != null) values.put(key, result);
          }
          if (opcode == PcodeOp.CALL || opcode == PcodeOp.CALLIND
              || opcode == PcodeOp.BRANCH || opcode == PcodeOp.CBRANCH
              || opcode == PcodeOp.BRANCHIND || opcode == PcodeOp.RETURN) values.clear();
        }
        previous = instruction.getFallThrough();
      }
    }
    return references;
  }

  private static boolean hasBranchEntry(ghidra.program.model.symbol.ReferenceManager refs,
      Address at) {
    for (var ref : refs.getReferencesTo(at)) {
      if (ref.getReferenceType().isFlow() && !ref.getReferenceType().isFallthrough()) {
        return true;
      }
    }
    return false;
  }

  private static boolean installCodeCallOverride(Program program, Address site, Address target) {
    if (program.getFunctionManager().getFunctionAt(target) == null) return false;
    var refs = program.getReferenceManager();
    var ownedMap = program.getUsrPropertyManager().getStringPropertyMap(CODE_CALL_OVERRIDES);
    String ownedTarget = ownedMap == null ? null : ownedMap.getString(site);
    for (var existing : refs.getReferencesFrom(site)) {
      if (existing.getSource() == SourceType.USER_DEFINED && existing.getReferenceType().isCall()) {
        return false;
      }
      if (existing.getReferenceType() == RefType.CALL_OVERRIDE_UNCONDITIONAL) {
        if (existing.getToAddress().equals(target)) {
          // Never claim ownership of a pre-existing override created by another analyzer.
          return false;
        }
        // Only replace a CALL_OVERRIDE_UNCONDITIONAL that ghidart itself owns.
        if (existing.getSource() != SourceType.ANALYSIS
            || ownedTarget == null || !ownedTarget.equals(existing.getToAddress().toString())) {
          return false;
        }
        refs.delete(existing);
      }
    }
    refs.addMemoryReference(site, target, RefType.CALL_OVERRIDE_UNCONDITIONAL,
        SourceType.ANALYSIS, -1);
    recordCodeCallOverride(program, site, target);
    return true;
  }

  private static void revokeCodeCallOverride(Program program, Address site) {
    var ownedMap = program.getUsrPropertyManager().getStringPropertyMap(CODE_CALL_OVERRIDES);
    if (ownedMap == null) return;
    String ownedTarget = ownedMap.getString(site);
    if (ownedTarget == null) return;
    var refs = program.getReferenceManager();
    for (var existing : refs.getReferencesFrom(site)) {
      if (existing.getReferenceType() == RefType.CALL_OVERRIDE_UNCONDITIONAL
          && existing.getSource() == SourceType.ANALYSIS
          && ownedTarget.equals(existing.getToAddress().toString())) {
        refs.delete(existing);
      }
    }
    ownedMap.remove(site);
  }

  private static void recordCodeCallOverride(Program program, Address site, Address target) {
    var ownedMap = program.getUsrPropertyManager().getStringPropertyMap(CODE_CALL_OVERRIDES);
    if (ownedMap == null) {
      try {
        ownedMap = program.getUsrPropertyManager().createStringPropertyMap(CODE_CALL_OVERRIDES);
      } catch (ghidra.util.exception.DuplicateNameException e) {
        throw new IllegalStateException(e);
      }
    }
    ownedMap.add(site, target.toString());
  }

  /** Bring validated pool identity into selected-function decompiler locals.
   * Multiple LOADs/slots at one instruction are deliberately left unchanged;
   * a native reference alone does not identify which SSA output carries a value.
   */
  static int nameValues(Program program, ghidra.program.model.listing.Function function,
      ghidra.program.model.pcode.HighFunction high, boolean poolNames, boolean threadNames,
      java.util.function.BiPredicate<Varnode, String> assignName, TaskMonitor monitor) throws CancelledException {
    var facts = program.getUsrPropertyManager().getStringPropertyMap(ghidart.snapshot.DartObjectGraph.FACTS);
    int named = 0;
    var loads = new HashMap<Address, java.util.List<PcodeOp>>();
    for (var it = high.getPcodeOps(); it.hasNext();) {
      monitor.checkCancelled();
      var op = it.next();
      if (op.getOpcode() == PcodeOp.LOAD && function.getBody().contains(op.getSeqnum().getTarget())) {
        loads.computeIfAbsent(op.getSeqnum().getTarget(), ignored -> new java.util.ArrayList<>()).add(op);
      }
    }
    for (var site : loads.entrySet()) {
      monitor.checkCancelled();
      if (site.getValue().size() != 1) continue;
      Long offset = null;
      Address poolSlot = null;
      boolean ambiguous = false;
      for (var reference : ghidart.snapshot.DartObjectGraph.from(program, site.getKey())) {
        if (reference.getReferenceType() != RefType.READ) continue;
        String json = facts == null ? null : facts.getString(reference.getToAddress());
        if (json == null) continue;
        var slot = com.google.gson.JsonParser.parseString(json).getAsJsonObject();
        if (!slot.has("poolRef") || !slot.has("index")) continue;
        if (offset != null) { ambiguous = true; break; }
        offset = DartClusterParser.PoolEntry.byteOffsetFromUntaggedPool(slot.get("index").getAsLong());
        poolSlot = reference.getToAddress();
      }
      if (poolNames && !ambiguous && offset != null) {
        if (assignName.test(site.getValue().getFirst().getOutput(),
            "pp_" + Long.toHexString(offset) + valueName(program, poolSlot))) named++;
      } else if (threadNames && offset == null) {
        Address field = null;
        for (var reference : program.getReferenceManager().getReferencesFrom(site.getKey())) {
          var block = program.getMemory().getBlock(reference.getToAddress());
          if (!reference.getReferenceType().isRead() || block == null
              || !(block.getName().equals("DartSlots_THR") || block.getName().startsWith("DartSlots_THR_"))) continue;
          if (field != null && !field.equals(reference.getToAddress())) { ambiguous = true; break; }
          field = reference.getToAddress();
        }
        if (!ambiguous && field != null) {
          var symbol = program.getSymbolTable().getPrimarySymbol(field);
          String name = symbol == null ? "offset_" + Long.toHexString(field.getOffset()) : symbol.getName();
          var block = program.getMemory().getBlock(field);
          if (block.getName().startsWith("DartSlots_THR_")) {
            name = block.getName().substring("DartSlots_THR_".length()) + "_" + name;
          }
          if (assignName.test(site.getValue().getFirst().getOutput(), "thr_" + name)) named++;
        }
      }
    }
    return named;
  }

  /** An initial-value hint, never a substitution for a mutable pool load.
   * Character bytes are reached through the already-validated slot DATA reference.
   * Base-object names live on the logical identity, not on a fabricated heap image.
   */
  private static String valueName(Program program, Address slot) {
    var info = ghidart.snapshot.DartPoolValues.describeSlotRecord(program, slot);
    if (info != null) {
      if (info.kind() == ghidart.snapshot.DartPoolValues.Kind.STRING && info.stringLiteral() != null) {
        return formatLocalSuffix("_str", info.stringLiteral());
      }
      if (info.kind() == ghidart.snapshot.DartPoolValues.Kind.UNLINKED_CALL) {
        String sel = info.summary().replaceFirst("^UnlinkedCall\\s+", "").replaceFirst("\\s*\\(patchable\\)$", "");
        return formatLocalSuffix("_call_", sel);
      }
      if (info.slotTag() != null && !info.slotTag().isEmpty()) {
        return "_" + info.slotTag() + (info.patchable() ? "_mut" : "");
      }
    }
    for (var reference : ghidart.snapshot.DartObjectGraph.from(program, slot)) {
      if (reference.getReferenceType() != RefType.DATA) continue;
      Address target = reference.getToAddress();
      var data = program.getListing().getDataAt(target);
      if (data != null && data.hasStringValue()) {
        return formatLocalSuffix("_str", String.valueOf(data.getValue()));
      }
      String name = ghidart.snapshot.DartObjectGraph.describe(program, target);
      int base = name.indexOf("BaseObjects::");
      if (base >= 0) return "_" + name.substring(base + 13);
    }
    return "";
  }

  private static String formatLocalSuffix(String prefix, String text) {
    var name = new StringBuilder(prefix);
    text.codePoints().limit(32).forEach(character ->
        name.appendCodePoint(Character.isLetterOrDigit(character) ? character : '_'));
    return name.toString();
  }

  /** Query the sparse reference index once, rather than once per instruction. */
  private static AddressSet incomingFlow(Program program, List<Range> ranges,
      TaskMonitor monitor) throws CancelledException {
    var image = new AddressSet();
    for (var range : ranges) {
      monitor.checkCancelled();
      image.add(range.start(), range.end());
    }
    var targets = new AddressSet();
    monitor.setMessage("Indexing Dart pool control-flow joins");
    var manager = program.getReferenceManager();
    for (var it = manager.getReferenceDestinationIterator(image, true); it.hasNext();) {
      monitor.checkCancelled();
      Address target = it.next();
      for (var ref : manager.getReferencesTo(target)) {
        if (ref.getReferenceType().isFlow()) {
          targets.add(target);
          break;
        }
      }
    }
    return targets;
  }

  private static Value evaluate(Map<Key, Value> values, PcodeOp op) {
    if (op.getOutput() == null || op.getNumInputs() == 0) return null;
    Value a = read(values, op.getInput(0));
    int opcode = op.getOpcode();
    if (a == null) return null;
    if (opcode == PcodeOp.COPY || opcode == PcodeOp.INT_ZEXT || opcode == PcodeOp.CAST) {
      return a.kind() == ValueKind.CONSTANT || op.getOutput().getSize() == 8 ? a : null;
    }
    if (op.getNumInputs() != 2) return null;
    Value b = read(values, op.getInput(1));
    if (b == null) return null;
    if (opcode == PcodeOp.INT_ADD) {
      if (a.kind() == ValueKind.CONSTANT && b.kind() == ValueKind.CONSTANT) {
        return Value.constant(a.offset() + b.offset());
      }
      if (a.kind() == ValueKind.PP && b.kind() == ValueKind.CONSTANT) {
        return Value.pp(a.offset() + b.offset());
      }
      if (b.kind() == ValueKind.PP && a.kind() == ValueKind.CONSTANT) {
        return Value.pp(a.offset() + b.offset());
      }
      if (a.kind() == ValueKind.CODE_OBJECT && b.kind() == ValueKind.CONSTANT) {
        return Value.codeObject(a.target(), a.offset() + b.offset());
      }
      if (b.kind() == ValueKind.CODE_OBJECT && a.kind() == ValueKind.CONSTANT) {
        return Value.codeObject(b.target(), a.offset() + b.offset());
      }
      return null;
    }
    if (opcode == PcodeOp.INT_SUB && b.kind() == ValueKind.CONSTANT) {
      return switch (a.kind()) {
        case CONSTANT -> Value.constant(a.offset() - b.offset());
        case PP -> Value.pp(a.offset() - b.offset());
        case CODE_OBJECT -> Value.codeObject(a.target(), a.offset() - b.offset());
        default -> null;
      };
    }
    if (a.kind() != ValueKind.CONSTANT || b.kind() != ValueKind.CONSTANT) return null;
    return switch (opcode) {
      case PcodeOp.INT_LEFT -> b.offset() >= 0 && b.offset() < 64 ? Value.constant(a.offset() << b.offset()) : null;
      case PcodeOp.INT_OR -> Value.constant(a.offset() | b.offset());
      case PcodeOp.INT_AND -> Value.constant(a.offset() & b.offset());
      default -> null;
    };
  }

  private static Key key(Varnode node) { return new Key(node.getAddress(), node.getSize()); }

  private static Value read(Map<Key, Value> values, Varnode node) {
    return node.isConstant() ? Value.constant(node.getOffset()) : values.get(key(node));
  }

  private static boolean overlap(Key a, Key b) {
    return a.address().getAddressSpace().equals(b.address().getAddressSpace())
        && a.address().getOffset() < b.address().getOffset() + b.size()
        && b.address().getOffset() < a.address().getOffset() + a.size();
  }
}
