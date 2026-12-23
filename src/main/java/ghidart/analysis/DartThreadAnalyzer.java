package ghidart.analysis;

import com.google.gson.Gson;
import com.google.gson.JsonParser;
import ghidart.listing.DartNamespaces;
import ghidart.listing.DartSlotViews;
import ghidart.snapshot.DartObjectFacts;
import ghidart.target.DartTarget;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.data.CategoryPath;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeConflictHandler;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.data.FunctionDefinitionDataType;
import ghidra.program.model.data.ParameterDefinition;
import ghidra.program.model.data.ParameterDefinitionImpl;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.data.Structure;
import ghidra.program.model.data.StructureDataType;
import ghidra.program.model.data.TypeDef;
import ghidra.program.model.data.TypedefDataType;
import ghidra.program.model.data.Undefined8DataType;
import ghidra.program.model.data.UnsignedIntegerDataType;
import ghidra.program.model.data.UnsignedLongLongDataType;
import ghidra.program.model.data.VoidDataType;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.LocalVariableImpl;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.Variable;
import ghidra.program.model.listing.VariableStorage;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.Namespace;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.Msg;
import ghidra.util.exception.CancelledException;
import ghidra.util.exception.DuplicateNameException;
import ghidra.util.exception.InvalidInputException;
import ghidra.util.task.TaskMonitor;
import java.io.IOException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.stream.Collectors;

/**
 * Structurally proves Dart {@code THR} (Thread) field roles from machine code,
 * persists proved roles independently of mutable Ghidra symbol names, and
 * publishes {@code /Dart/DartThread} and {@code /Dart/DartStaticFieldTable} types.
 */
public final class DartThreadAnalyzer {
  private static final String THREAD_ROLES_OPTION = "threadRoles";
  private static final Gson JSON = new Gson();
  private static final CategoryPath DART_CATEGORY = new CategoryPath("/Dart");

  private static final List<String> PROVED_THREAD_ROLES = List.of(
      "stack_limit", "write_barrier_mask", "heap_base", "dispatch_table",
      "field_table_values", "shared_field_table_values", "null_object", "sentinel",
      "bool_true", "bool_false", "top", "end", "vm_tag",
      "stack_overflow_stub", "stack_overflow_stub_alt",
      "write_barrier_entry", "array_write_barrier_entry",
      "write_barrier_wrapper_RAX", "write_barrier_wrapper_RBX",
      "write_barrier_wrapper_RCX", "write_barrier_wrapper_RDX",
      "write_barrier_wrapper_RSI", "write_barrier_wrapper_RDI",
      "write_barrier_wrapper_R8", "write_barrier_wrapper_R9",
      "write_barrier_wrapper_R10", "write_barrier_wrapper_R12",
      "write_barrier_wrapper_R13");

  /** Per-source structural THR role evidence (e.g. snapshot:vm, snapshot:isolate, region:...). */
  public record RoleEvidence(Map<String, Long> proved, Set<String> conflicted) {}

  /** Effective THR roles merged across all active evidence sources. */
  public record ResolvedThreadRoles(Map<String, Long> roles, Set<String> conflicted) {}

  private record ThreadAccess(Address site, RefType type, int width) {}
  private record StaticFieldTables(DataType normal, DataType shared) {}
  private record StaticFieldEntry(String memberName, String comment) {}

  private DartThreadAnalyzer() {}

  /** Merge per-source THR role evidence into current uniquely proved and conflicted roles.
   * Replacing or removing a source naturally revokes disappeared evidence and resolves
   * past conflicts when the conflicting source is updated or fixed.
   */
  public static ResolvedThreadRoles resolveThreadRoles(Map<String, RoleEvidence> sources) {
    var conflicted = new LinkedHashSet<String>();
    var roleOffsets = new LinkedHashMap<String, Set<Long>>();
    if (sources != null) {
      for (var evidence : sources.values()) {
        if (evidence == null) continue;
        if (evidence.conflicted() != null) conflicted.addAll(evidence.conflicted());
        if (evidence.proved() != null) {
          for (var entry : evidence.proved().entrySet()) {
            if (entry.getKey() == null || entry.getValue() == null || entry.getValue() < 0) continue;
            roleOffsets.computeIfAbsent(entry.getKey(), unused -> new LinkedHashSet<>())
                .add(entry.getValue());
          }
        }
      }
    }
    // Both guards share an ABI. A source may observe just the second slot or
    // label the pair in reverse order. Assign names only after taking the union.
    String guard = "stack_overflow_stub";
    String alternate = "stack_overflow_stub_alt";
    var guards = new java.util.TreeSet<Long>();
    for (String name : List.of(guard, alternate)) {
      var offsets = roleOffsets.remove(name);
      if (offsets != null) guards.addAll(offsets);
    }
    if (conflicted.contains(guard) || conflicted.contains(alternate)
        || guards.size() > 2 || (guards.size() == 2 && guards.last() - guards.first() != 8)) {
      conflicted.add(guard);
      conflicted.add(alternate);
    } else if (!guards.isEmpty()) {
      roleOffsets.put(guard, Set.of(guards.first()));
      if (guards.size() == 2) roleOffsets.put(alternate, Set.of(guards.last()));
    }
    var roles = new LinkedHashMap<String, Long>();
    var offsetOwners = new LinkedHashMap<Long, List<String>>();
    for (var entry : roleOffsets.entrySet()) {
      String role = entry.getKey();
      if (conflicted.contains(role)) continue;
      var offsets = entry.getValue();
      if (offsets.size() > 1) {
        conflicted.add(role);
        continue;
      }
      if (offsets.size() == 1) {
        long offset = offsets.iterator().next();
        roles.put(role, offset);
        offsetOwners.computeIfAbsent(offset, unused -> new ArrayList<>()).add(role);
      }
    }
    for (var entry : offsetOwners.entrySet()) {
      if (entry.getValue().size() > 1) {
        for (String role : entry.getValue()) {
          roles.remove(role);
          conflicted.add(role);
        }
      }
    }
    return new ResolvedThreadRoles(roles, conflicted);
  }

  private static Map<String, RoleEvidence> loadThreadRoleSources(Program program) {
    String raw = program.getOptions("ghidart").getString(THREAD_ROLES_OPTION, null);
    if (raw == null || raw.isEmpty()) return null;
    try {
      var obj = JsonParser.parseString(raw).getAsJsonObject();
      var sources = new LinkedHashMap<String, RoleEvidence>();
      if (obj.has("sources") && obj.get("sources").isJsonObject()) {
        for (var sourceEntry : obj.getAsJsonObject("sources").entrySet()) {
          if (!sourceEntry.getValue().isJsonObject()) continue;
          var srcObj = sourceEntry.getValue().getAsJsonObject();
          var proved = new LinkedHashMap<String, Long>();
          if (srcObj.has("proved") && srcObj.get("proved").isJsonObject()) {
            for (var e : srcObj.getAsJsonObject("proved").entrySet()) {
              if (e.getValue().isJsonPrimitive() && e.getValue().getAsJsonPrimitive().isNumber()) {
                proved.put(e.getKey(), e.getValue().getAsLong());
              }
            }
          }
          var conflicted = new LinkedHashSet<String>();
          if (srcObj.has("conflicted") && srcObj.get("conflicted").isJsonArray()) {
            for (var elem : srcObj.getAsJsonArray("conflicted")) {
              if (elem.isJsonPrimitive()) conflicted.add(elem.getAsString());
            }
          }
          sources.put(sourceEntry.getKey(), new RoleEvidence(proved, conflicted));
        }
        return sources;
      }
      // Legacy v1 format {"roles": {...}, "conflicted": [...]}: keep readable until replaced.
      var roles = new LinkedHashMap<String, Long>();
      if (obj.has("roles") && obj.get("roles").isJsonObject()) {
        for (var e : obj.getAsJsonObject("roles").entrySet()) {
          if (e.getValue().isJsonPrimitive() && e.getValue().getAsJsonPrimitive().isNumber()) {
            roles.put(e.getKey(), e.getValue().getAsLong());
          }
        }
      }
      var conflicted = new LinkedHashSet<String>();
      if (obj.has("conflicted") && obj.get("conflicted").isJsonArray()) {
        for (var elem : obj.getAsJsonArray("conflicted")) {
          if (elem.isJsonPrimitive()) conflicted.add(elem.getAsString());
        }
      }
      sources.put("legacy", new RoleEvidence(roles, conflicted));
      return sources;
    } catch (RuntimeException e) {
      Msg.warn(DartThreadAnalyzer.class,
          "Ignoring corrupt ghidart.threadRoles option: " + e.getMessage());
      return null;
    }
  }

  private static void saveThreadRoleSources(Program program, Map<String, RoleEvidence> sources) {
    var root = new LinkedHashMap<String, Object>();
    root.put("version", 2);
    var encodedSources = new LinkedHashMap<String, Object>();
    for (var entry : sources.entrySet()) {
      var src = new LinkedHashMap<String, Object>();
      src.put("proved", entry.getValue().proved());
      src.put("conflicted", List.copyOf(entry.getValue().conflicted()));
      encodedSources.put(entry.getKey(), src);
    }
    root.put("sources", encodedSources);
    program.getOptions("ghidart").setString(THREAD_ROLES_OPTION, JSON.toJson(root));
  }

  private static String regionSourceKey(AddressSetView region) {
    if (region == null || region.isEmpty()) return "region:empty";
    return "region:" + region.getMinAddress() + "-" + region.getMaxAddress();
  }

  /** Record a validated THR role offset in structured program storage (independent of symbol names). */
  public static void recordProvedThreadRole(Program program, String role, long offset) {
    recordProvedThreadRole(program, "explicit", role, offset);
  }

  /** Record a validated THR role offset under an explicit evidence source key. */
  public static void recordProvedThreadRole(Program program, String sourceKey, String role, long offset) {
    if (program == null || sourceKey == null || sourceKey.isBlank()
        || role == null || role.isBlank() || offset < 0) return;
    var sources = loadThreadRoleSources(program);
    if (sources == null) sources = new LinkedHashMap<>();
    var existing = sources.get(sourceKey);
    var proved = existing == null ? new LinkedHashMap<String, Long>() : new LinkedHashMap<>(existing.proved());
    var conflicted = existing == null ? new LinkedHashSet<String>() : new LinkedHashSet<>(existing.conflicted());
    conflicted.remove(role);
    proved.put(role, offset);
    sources.put(sourceKey, new RoleEvidence(proved, conflicted));
    saveThreadRoleSources(program, sources);
  }

  /** Return the byte offset of a uniquely proved or imported THR slot role, or -1.
   * Reads structured per-source threadRoles first so user symbol renames never break analysis.
   * Falls back ONLY to IMPORTED (e.g. b4a) symbols, never arbitrary ANALYSIS/USER symbol names.
   */
  public static long provedThreadOffset(Program program, String role) {
    if (program == null || role == null) return -1;
    var sources = loadThreadRoleSources(program);
    if (sources != null) {
      var resolved = resolveThreadRoles(sources);
      if (resolved.conflicted().contains(role)) return -1;
      Long offset = resolved.roles().get(role);
      if (offset != null && offset >= 0) return offset;
    }
    return importedThreadSymbolOffset(program, role);
  }

  private static long importedThreadSymbolOffset(Program program, String role) {
    var block = program.getMemory().getBlock("DartSlots_THR");
    if (block == null) return -1;
    var table = program.getSymbolTable();
    long found = -1;
    for (var symbol : table.getSymbols(role)) {
      if (!block.contains(symbol.getAddress())) continue;
      if (symbol.getSource() != SourceType.IMPORTED) continue;
      long offset = symbol.getAddress().getOffset();
      if (found >= 0 && found != offset) return -1;
      found = offset;
    }
    return found;
  }

  /** Observe fixed THR accesses without a snapshot layout or b4a export.
   * Only address arithmetic inside one decoded instruction is followed. Structural
   * machine-code idioms prove unique Thread roles, revoke stale roles on conflict or
   * disappearance, and recover roles when conflicts are cleared on rescan.
   */
  public static int publishThreadAccesses(Program program, AddressSetView region,
      TaskMonitor monitor) throws IOException, CancelledException {
    return publishThreadAccesses(program, regionSourceKey(region), region, monitor);
  }

  /** Observe fixed THR accesses and persist evidence under {@code sourceKey} so rescanning
   * the same source cleanly replaces its prior claims instead of accumulating stale state.
   */
  public static int publishThreadAccesses(Program program, String sourceKey, AddressSetView region,
      TaskMonitor monitor) throws IOException, CancelledException {
    var thr = program.getRegister("THR");
    if (thr == null) return 0;
    var gdt = program.getRegister("GDT");
    var target = DartTarget.of(program);
    var root = new Varnode(thr.getAddress(), thr.getMinimumByteSize());
    var accesses = new LinkedHashMap<Long, List<ThreadAccess>>();
    var roleCandidates = new LinkedHashMap<String, Set<Long>>();
    var gdtFunctions = new LinkedHashSet<Function>();
    var fm = program.getFunctionManager();
    long length = 0;
    var instructions = program.getListing().getInstructions(region, true);
    monitor.initialize(region.getNumAddresses(), "Linking observed THR offsets");
    while (instructions.hasNext()) {
      monitor.checkCancelled();
      var instruction = instructions.next();
      monitor.increment(instruction.getLength());
      if (gdt != null && readsRegister(instruction, gdt)) {
        var function = fm.getFunctionContaining(instruction.getAddress());
        if (function != null) gdtFunctions.add(function);
      }
      var offsets = new HashMap<Varnode, Long>();
      offsets.put(root, 0L);
      for (var op : instruction.getPcode()) {
        int opcode = op.getOpcode();
        if (opcode == PcodeOp.LOAD || opcode == PcodeOp.STORE) {
          Long offset = offsets.get(op.getInput(1));
          int width = opcode == PcodeOp.LOAD ? op.getOutput().getSize() : op.getInput(2).getSize();
          if (offset != null && offset >= 0 && offset <= Integer.MAX_VALUE - width) {
            accesses.computeIfAbsent(offset, unused -> new ArrayList<>()).add(
                new ThreadAccess(instruction.getAddress(),
                    opcode == PcodeOp.LOAD ? RefType.READ : RefType.WRITE, width));
            if (opcode == PcodeOp.LOAD) {
              String role = target == DartTarget.X64
                  ? DartX64Helpers.proveThreadRole(instruction, offset)
                  : target == DartTarget.ARM64
                      ? DartArm64Helpers.proveThreadRole(instruction, offset)
                      : null;
              if (role != null) {
                roleCandidates.computeIfAbsent(role, unused -> new LinkedHashSet<>()).add(offset);
              }
            } else if (opcode == PcodeOp.STORE
                && DartLeafCalls.isProvedVmTagStore(program, instruction, offset)) {
              roleCandidates.computeIfAbsent("vm_tag", unused -> new LinkedHashSet<>()).add(offset);
            }
            length = Math.max(length, offset + width);
          }
        }
        var output = op.getOutput();
        if (output == null) continue;
        Long offset = null;
        if (opcode == PcodeOp.COPY) offset = offsets.get(op.getInput(0));
        else if (opcode == PcodeOp.INT_ADD || opcode == PcodeOp.INT_SUB) {
          Long left = offsets.get(op.getInput(0));
          Long right = offsets.get(op.getInput(1));
          if (left != null && op.getInput(1).isConstant()) {
            offset = opcode == PcodeOp.INT_ADD ? left + op.getInput(1).getOffset()
                : left - op.getInput(1).getOffset();
          } else if (opcode == PcodeOp.INT_ADD && right != null && op.getInput(0).isConstant()) {
            offset = right + op.getInput(0).getOffset();
          }
        }
        offsets.keySet().removeIf(value ->
            value.getAddress().getAddressSpace().equals(output.getAddress().getAddressSpace())
            && value.getOffset() < output.getOffset() + output.getSize()
            && output.getOffset() < value.getOffset() + value.getSize());
        if (offset != null && output.getSize() == 8) offsets.put(output, offset);
      }
    }
    monitor.setProgress(region.getNumAddresses());
    if (gdt != null && !gdtFunctions.isEmpty()) {
      var gdtType = dispatchTablePointerType(program);
      for (var function : gdtFunctions) {
        monitor.checkCancelled();
        attachAmbientRegister(program, function, gdt, gdtType);
      }
    }
    var scanProved = new LinkedHashMap<String, Long>();
    var scanConflicted = new LinkedHashSet<String>();
    var claimedOffsets = new HashMap<Long, String>();
    for (var entry : roleCandidates.entrySet()) {
      String role = entry.getKey();
      var offsets = entry.getValue();
      if (offsets.size() == 1) {
        claimRole(role, offsets.iterator().next(), claimedOffsets, scanProved, scanConflicted);
      } else if ("stack_overflow_stub".equals(role) && offsets.size() == 2) {
        var pair = offsets.stream().sorted().toList();
        claimRole(role, pair.get(0), claimedOffsets, scanProved, scanConflicted);
        claimRole("stack_overflow_stub_alt", pair.get(1), claimedOffsets, scanProved, scanConflicted);
      } else {
        scanConflicted.add(role);
      }
    }

    var sources = loadThreadRoleSources(program);
    boolean hadStored = sources != null;
    if (sources == null) sources = new LinkedHashMap<>();
    var previous = resolveThreadRoles(sources);
    if (sourceKey != null && sourceKey.startsWith("snapshot:")) {
      sources.remove("legacy");
    }
    boolean hadSource = sourceKey != null && sources.containsKey(sourceKey);
    if (scanProved.isEmpty() && scanConflicted.isEmpty()) {
      if (sourceKey != null) sources.remove(sourceKey);
    } else if (sourceKey != null) {
      sources.put(sourceKey, new RoleEvidence(scanProved, scanConflicted));
    }
    var current = resolveThreadRoles(sources);
    if (!sources.isEmpty() || hadStored || hadSource) {
      saveThreadRoleSources(program, sources);
    }

    var provedByOffset = new HashMap<Long, String>();
    for (var entry : current.roles().entrySet()) {
      provedByOffset.put(entry.getValue(), entry.getKey());
    }
    var previousByOffset = new HashMap<Long, String>();
    for (var entry : previous.roles().entrySet()) {
      previousByOffset.put(entry.getValue(), entry.getKey());
    }

    try {
      if (accesses.isEmpty()) {
        if (hadStored || hadSource) {
          reconcileThreadSymbols(program, previousByOffset, provedByOffset);
          publishThreadStruct(program, 0);
        }
        return 0;
      }
      Address start = DartSlotViews.exportedStructure(program, "DartThread", length, monitor);
      reconcileThreadSymbols(program, previousByOffset, provedByOffset);
      Namespace owner = DartSlotViews.exportedOwner(program, "DartThread");
      var touchedFunctions = new LinkedHashSet<Function>();
      int references = 0;
      for (var entry : accesses.entrySet()) {
        monitor.checkCancelled();
        Address slotTarget = start.add(entry.getKey());
        String widths = entry.getValue().stream().map(ThreadAccess::width).distinct().sorted()
            .map(Object::toString).collect(Collectors.joining(", "));
        String role = provedByOffset.get(entry.getKey());
        String label = role != null ? role : "offset_" + Long.toHexString(entry.getKey());
        String desc = role != null
            ? "Structurally proved THR role (" + role + "); access widths " + widths + "."
            : "Observed THR byte offset; access widths " + widths + ". Field layout unknown.";
        DartSlotViews.slot(program, slotTarget, owner, label, desc, SourceType.ANALYSIS);
        for (var access : entry.getValue()) {
          if (DartSlotViews.linkMnemonicSlotReference(program, access.site(), slotTarget, access.type())) {
            references++;
          }
          var function = fm.getFunctionContaining(access.site());
          if (function != null) touchedFunctions.add(function);
        }
      }
      publishThreadStruct(program, length);
      var thrType = threadPointerType(program);
      if (thrType != null) {
        for (var function : touchedFunctions) {
          monitor.checkCancelled();
          attachAmbientRegister(program, function, thr, thrType);
        }
      }
      return references;
    } catch (Exception e) {
      if (e instanceof CancelledException cancelled) throw cancelled;
      throw new IOException("Cannot publish observed THR offsets", e);
    }
  }

  private static void reconcileThreadSymbols(Program program,
      Map<Long, String> previousByOffset, Map<Long, String> currentByOffset)
      throws DuplicateNameException, InvalidInputException {
    var block = program.getMemory().getBlock("DartSlots_THR");
    if (block == null) return;
    Address start = block.getStart();
    long blockLen = block.getSize();
    var table = program.getSymbolTable();
    var listing = program.getListing();
    for (var prev : previousByOffset.entrySet()) {
      long offset = prev.getKey();
      String oldRole = prev.getValue();
      if (oldRole.equals(currentByOffset.get(offset))) continue;
      if (offset < 0 || offset >= blockLen) continue;
      Address addr = start.add(offset);
      var primary = table.getPrimarySymbol(addr);
      if (primary != null && primary.getSource() == SourceType.ANALYSIS
          && primary.getName().equals(DartNamespaces.clean(oldRole))) {
        primary.setName("offset_" + Long.toHexString(offset), SourceType.ANALYSIS);
      }
      String comment = listing.getComment(CommentType.EOL, addr);
      if (comment != null && comment.startsWith("Offset model; not runtime memory. Structurally proved THR role")) {
        listing.setComment(addr, CommentType.EOL,
            "Offset model; not runtime memory. Observed THR byte offset. Field layout unknown.");
      }
    }
    for (var cur : currentByOffset.entrySet()) {
      long offset = cur.getKey();
      String newRole = cur.getValue();
      if (newRole.equals(previousByOffset.get(offset))) continue;
      if (offset < 0 || offset >= blockLen) continue;
      Address addr = start.add(offset);
      var primary = table.getPrimarySymbol(addr);
      if (primary != null && primary.getSource() == SourceType.ANALYSIS
          && primary.getName().equals("offset_" + Long.toHexString(offset))) {
        primary.setName(DartNamespaces.clean(newRole), SourceType.ANALYSIS);
      }
      String comment = listing.getComment(CommentType.EOL, addr);
      if (comment != null && comment.startsWith("Offset model; not runtime memory. Observed THR byte offset")) {
        listing.setComment(addr, CommentType.EOL,
            "Offset model; not runtime memory. Structurally proved THR role (" + newRole + ").");
      }
    }
  }

  private static void claimRole(String role, long offset, Map<Long, String> claimedOffsets,
      Map<String, Long> scanProved, Set<String> scanConflicted) {
    String prior = claimedOffsets.putIfAbsent(offset, role);
    if (prior != null && !prior.equals(role)) {
      scanConflicted.add(role);
      scanConflicted.add(prior);
      scanProved.remove(prior);
    } else {
      scanProved.put(role, offset);
    }
  }

  /** Publish a sparse /Dart/DartThread structure containing ONLY uniquely proved THR roles. */
  public static void publishThreadStruct(Program program) {
    publishThreadStruct(program, 0);
  }

  public static void publishThreadStruct(Program program, long observedLength) {
    var proved = new LinkedHashMap<String, Long>();
    for (String role : PROVED_THREAD_ROLES) {
      long offset = provedThreadOffset(program, role);
      if (offset >= 0 && offset <= 0x40000) proved.put(role, offset);
    }
    var dtm = program.getDataTypeManager();
    if (proved.isEmpty()) {
      if (dtm.getDataType(DART_CATEGORY, "DartThread") != null) {
        var empty = new StructureDataType(DART_CATEGORY, "DartThread", 0, dtm);
        empty.setDescription("No structurally proved Dart Thread fields.");
        dtm.addDataType(empty, DataTypeConflictHandler.REPLACE_HANDLER);
      }
      return;
    }
    var tagged = dtm.getDataType(DART_CATEGORY, "DartTagged64");
    if (tagged == null || tagged.getLength() != 8) {
      tagged = UnsignedLongLongDataType.dataType;
    }
    var target = DartTarget.of(program);
    var voidFn = new FunctionDefinitionDataType(DART_CATEGORY, "dart_void_fn", dtm);
    voidFn.setReturnType(VoidDataType.dataType);
    var resolvedVoidFn = dtm.addDataType(voidFn, DataTypeConflictHandler.REPLACE_HANDLER);

    var guardFn = new FunctionDefinitionDataType(DART_CATEGORY, "dart_stack_check_fn", dtm);
    guardFn.setReturnType(VoidDataType.dataType);
    String guardCc = DartStubContracts.guardConvention(target);
    if (program.getCompilerSpec().getCallingConvention(guardCc) != null) {
      try {
        guardFn.setCallingConvention(guardCc);
      } catch (InvalidInputException ignored) {
      }
    }
    var resolvedGuardFn = dtm.addDataType(guardFn, DataTypeConflictHandler.REPLACE_HANDLER);
    var dispatchPtr = dispatchTablePointerType(program);
    var staticTables = publishStaticFieldTables(program, tagged);

    int size = (int) Math.min(Math.max(0L, observedLength), 0x40000L);
    for (var entry : proved.entrySet()) {
      int width = "write_barrier_mask".equals(entry.getKey()) ? 4 : 8;
      size = Math.max(size, (int) entry.getValue().longValue() + width);
    }
    size = (size + 7) & ~7;
    var struct = new StructureDataType(DART_CATEGORY, "DartThread", size, dtm);
    struct.setDescription("Structurally proved Dart Thread fields only; unproved offsets stay undefined.");
    for (var entry : proved.entrySet()) {
      String role = entry.getKey();
      int off = entry.getValue().intValue();
      DataType fieldType = threadFieldType(program, target, dtm, role, tagged,
          resolvedVoidFn, resolvedGuardFn, dispatchPtr, staticTables);
      struct.replaceAtOffset(off, fieldType, fieldType.getLength(), role, "Structurally proved THR role");
    }
    dtm.addDataType(struct, DataTypeConflictHandler.REPLACE_HANDLER);
  }

  private static DataType threadFieldType(Program program, DartTarget target, DataTypeManager dtm,
      String role, DataType tagged, DataType resolvedVoidFn, DataType resolvedGuardFn,
      DataType dispatchPtr, StaticFieldTables staticTables) {
    if (role.startsWith("write_barrier_wrapper_")) {
      String reg = role.substring("write_barrier_wrapper_".length());
      return barrierFnPointerType(program, dtm, "dart_barrier_" + reg + "_fn",
          DartStubContracts.writeBarrierConvention(target, reg),
          DartStubContracts.writeBarrierParams(target, reg), resolvedVoidFn);
    }
    return switch (role) {
      case "stack_limit", "top", "end" -> new PointerDataType(dtm);
      case "write_barrier_mask" -> UnsignedIntegerDataType.dataType;
      case "heap_base" -> UnsignedLongLongDataType.dataType;
      case "dispatch_table" -> dispatchPtr;
      case "field_table_values" -> staticTables.normal() != null
          ? staticTables.normal() : new PointerDataType(tagged, dtm);
      case "shared_field_table_values" -> staticTables.shared() != null
          ? staticTables.shared() : new PointerDataType(tagged, dtm);
      case "null_object", "sentinel", "bool_true", "bool_false" -> tagged;
      case "stack_overflow_stub", "stack_overflow_stub_alt" ->
          new PointerDataType(resolvedGuardFn, dtm);
      case "write_barrier_entry" -> {
        String wbCc = DartStubContracts.writeBarrierEntryConvention(target);
        yield wbCc != null
            ? barrierFnPointerType(program, dtm, "dart_write_barrier_fn",
                wbCc, List.of("value", "object"), resolvedVoidFn)
            : new PointerDataType(resolvedVoidFn, dtm);
      }
      case "array_write_barrier_entry" -> barrierFnPointerType(program, dtm,
          "dart_array_write_barrier_fn",
          DartStubContracts.arrayBarrierConvention(target),
          List.of("value", "object", "slot"), resolvedVoidFn);
      default -> UnsignedLongLongDataType.dataType;
    };
  }

  private static DataType barrierFnPointerType(Program program, DataTypeManager dtm,
      String typeName, String ccName, List<String> paramNames, DataType fallbackVoidFn) {
    if (ccName == null || program.getCompilerSpec().getCallingConvention(ccName) == null) {
      return new PointerDataType(fallbackVoidFn, dtm);
    }
    var fn = new FunctionDefinitionDataType(DART_CATEGORY, typeName, dtm);
    fn.setReturnType(VoidDataType.dataType);
    var args = new ParameterDefinition[paramNames.size()];
    for (int i = 0; i < paramNames.size(); i++) {
      args[i] = new ParameterDefinitionImpl(paramNames.get(i), Undefined8DataType.dataType, null);
    }
    fn.setArguments(args);
    try {
      fn.setCallingConvention(ccName);
    } catch (InvalidInputException ignored) {
      return new PointerDataType(fallbackVoidFn, dtm);
    }
    var resolved = dtm.addDataType(fn, DataTypeConflictHandler.REPLACE_HANDLER);
    return new PointerDataType(resolved, dtm);
  }

  private static StaticFieldTables publishStaticFieldTables(Program program, DataType tagged) {
    var objectFacts = DartObjectFacts.open(program);
    if (objectFacts == null) return new StaticFieldTables(null, null);
    var normalFields = new TreeMap<Integer, StaticFieldEntry>();
    var sharedFields = new TreeMap<Integer, StaticFieldEntry>();
    for (var field : objectFacts.staticFields()) {
      String cleanField = stripPrivateKey(field.fieldName());
      String shortOwner = stripPrivateKey(field.shortOwner());
      String memberBase = shortOwner.isEmpty() ? cleanField : shortOwner + "_" + cleanField;
      String member = sanitizeStructMember(memberBase, field.id());
      String comment = (field.fullOwner() != null ? field.fullOwner() + "." : "") + field.fieldName()
          + " [" + (field.shared() ? "shared static #" : "static #") + field.id() + "]";
      var targetMap = field.shared() ? sharedFields : normalFields;
      targetMap.put(field.id(), new StaticFieldEntry(member, comment));
    }
    var dtm = program.getDataTypeManager();
    var normalPtr = buildStaticFieldTableStruct(dtm, "DartStaticFieldTable", tagged, normalFields);
    var sharedPtr = buildStaticFieldTableStruct(dtm, "DartSharedStaticFieldTable", tagged, sharedFields);
    return new StaticFieldTables(normalPtr, sharedPtr);
  }

  private static DataType buildStaticFieldTableStruct(DataTypeManager dtm, String structName,
      DataType tagged, TreeMap<Integer, StaticFieldEntry> entries) {
    if (entries.isEmpty()) return null;
    int maxId = entries.lastKey();
    int structSize = (maxId + 1) * 8;
    var struct = new StructureDataType(DART_CATEGORY, structName, structSize, dtm);
    struct.setDescription("Dart L2 static field table (" + entries.size() + " named static fields; slot offset = id * 8).");
    var usedNames = new HashSet<String>();
    for (var entry : entries.entrySet()) {
      int id = entry.getKey();
      String name = entry.getValue().memberName();
      if (!usedNames.add(name)) {
        name = name + "_" + id;
        usedNames.add(name);
      }
      struct.replaceAtOffset(id * 8, tagged, 8, name, entry.getValue().comment());
    }
    if (maxId <= 8192) {
      for (int id = 0; id <= maxId; id++) {
        if (entries.containsKey(id)) continue;
        String placeholder = "slot_" + id;
        while (!usedNames.add(placeholder)) placeholder = "_" + placeholder;
        struct.replaceAtOffset(id * 8, tagged, 8, placeholder, "Unnamed static field slot #" + id);
      }
    }
    var resolved = dtm.addDataType(struct, DataTypeConflictHandler.REPLACE_HANDLER);
    return new PointerDataType(resolved, dtm);
  }

  /** Return DartThread* when /Dart/DartThread has at least one proved field. */
  public static DataType threadPointerType(Program program) {
    var dtm = program.getDataTypeManager();
    var type = dtm.getDataType(DART_CATEGORY, "DartThread");
    if (!(type instanceof Structure struct) || struct.getNumDefinedComponents() == 0) {
      return null;
    }
    // A typed register local otherwise looks like an uninitialized C local.
    // Keep THR out of the explicit parameter list and show its physical source.
    var pointer = new PointerDataType(struct, dtm);
    for (var alias : program.getRegister("THR").getAliases()) {
      var name = "DartThread_in_" + alias;
      var old = dtm.getDataType(DART_CATEGORY, name);
      if (old != null) return old instanceof TypeDef def
          && def.getDataType().isEquivalent(pointer) ? old : pointer;
      return new TypedefDataType(DART_CATEGORY, name, pointer, dtm);
    }
    return pointer;
  }

  /** Return dart_dispatch_fn** for typing ARM64 GDT and x64 THR->dispatch_table. */
  public static DataType dispatchTablePointerType(Program program) {
    var dtm = program.getDataTypeManager();
    var resolved = dtm.getDataType(DART_CATEGORY, "dart_dispatch_fn");
    if (resolved == null) {
      var fn = new FunctionDefinitionDataType(DART_CATEGORY, "dart_dispatch_fn", dtm);
      fn.setReturnType(UnsignedLongLongDataType.dataType);
      resolved = dtm.addDataType(fn, DataTypeConflictHandler.REPLACE_HANDLER);
    }
    var fnPtr = new PointerDataType(resolved, dtm);
    return new PointerDataType(fnPtr, dtm);
  }

  /** Attach an analysis-owned local type for an ambient pinned Dart register (THR or GDT). */
  public static Variable attachAmbientRegister(Program program, Function function,
      Register register, DataType type) {
    if (program == null || function == null || register == null || type == null
        || type.getLength() != register.getMinimumByteSize()) {
      return null;
    }
    try {
      var storage = new VariableStorage(program, register);
      for (var existing : function.getAllVariables()) {
        // Older databases already have a plain DartThread* local at entry.
        if (type instanceof TypeDef alias && !(existing instanceof ghidra.program.model.listing.Parameter)
            && existing.getSource() == SourceType.ANALYSIS && existing.getFirstUseOffset() == 0
            && existing.getVariableStorage().equals(storage) && existing.getName().equals(register.getName())
            && existing.getDataType().isEquivalent(alias.getDataType())) {
          existing.setDataType(type, SourceType.ANALYSIS);
          return null;
        }
        if (existing.getVariableStorage().equals(storage)
            || existing.getName().equals(register.getName())) return null;
      }
      return function.addLocalVariable(
          new LocalVariableImpl(register.getName(), 0, type, storage, program),
          SourceType.ANALYSIS);
    } catch (InvalidInputException | DuplicateNameException e) {
      return null;
    }
  }

  private static boolean readsRegister(Instruction instruction, Register register) {
    for (Object input : instruction.getInputObjects()) {
      if (register.equals(input)) return true;
    }
    return false;
  }

  private static String stripPrivateKey(String name) {
    return name == null ? "" : name.replaceAll("@[0-9]{4,}", "");
  }

  private static String sanitizeStructMember(String raw, int id) {
    if (raw == null || raw.isEmpty()) return "static_" + id;
    var sb = new StringBuilder(raw.length());
    for (int i = 0; i < raw.length(); i++) {
      char c = raw.charAt(i);
      if (Character.isLetterOrDigit(c) || c == '_') sb.append(c);
      else sb.append('_');
    }
    String clean = sb.toString();
    if (clean.isEmpty() || Character.isDigit(clean.charAt(0))) clean = "f_" + clean;
    return clean.length() <= 80 ? clean : clean.substring(0, 80);
  }
}
