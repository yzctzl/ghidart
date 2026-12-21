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
import ghidra.program.model.data.Undefined8DataType;
import ghidra.program.model.data.UnsignedIntegerDataType;
import ghidra.program.model.data.UnsignedLongLongDataType;
import ghidra.program.model.data.VoidDataType;
import ghidra.program.model.lang.Register;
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
      "top", "end", "stack_overflow_stub", "stack_overflow_stub_alt",
      "write_barrier_entry", "array_write_barrier_entry",
      "write_barrier_wrapper_RAX", "write_barrier_wrapper_RBX",
      "write_barrier_wrapper_RCX", "write_barrier_wrapper_RDX",
      "write_barrier_wrapper_RSI", "write_barrier_wrapper_RDI",
      "write_barrier_wrapper_R8", "write_barrier_wrapper_R9",
      "write_barrier_wrapper_R10", "write_barrier_wrapper_R12",
      "write_barrier_wrapper_R13");

  private record StoredThreadRoles(Map<String, Long> roles, Set<String> conflicted) {}
  private record ThreadAccess(Address site, RefType type, int width) {}
  private record StaticFieldTables(DataType normal, DataType shared) {}
  private record StaticFieldEntry(String memberName, String comment) {}

  private DartThreadAnalyzer() {}

  private static StoredThreadRoles loadThreadRoles(Program program) {
    String raw = program.getOptions("ghidart").getString(THREAD_ROLES_OPTION, null);
    if (raw == null || raw.isEmpty()) return null;
    try {
      var obj = JsonParser.parseString(raw).getAsJsonObject();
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
      return new StoredThreadRoles(roles, conflicted);
    } catch (RuntimeException e) {
      return new StoredThreadRoles(new LinkedHashMap<>(), new LinkedHashSet<>());
    }
  }

  private static void saveThreadRoles(Program program, StoredThreadRoles state) {
    var root = new LinkedHashMap<String, Object>();
    root.put("roles", state.roles());
    root.put("conflicted", List.copyOf(state.conflicted()));
    program.getOptions("ghidart").setString(THREAD_ROLES_OPTION, JSON.toJson(root));
  }

  /** Record a validated THR role offset in structured program storage (independent of symbol names). */
  public static void recordProvedThreadRole(Program program, String role, long offset) {
    if (program == null || role == null || role.isBlank() || offset < 0) return;
    var state = loadThreadRoles(program);
    if (state == null) {
      state = new StoredThreadRoles(new LinkedHashMap<>(), new LinkedHashSet<>());
    }
    state.conflicted().remove(role);
    state.roles().put(role, offset);
    saveThreadRoles(program, state);
  }

  /** Return the byte offset of a uniquely proved or imported THR slot role, or -1.
   * Reads structured threadRoles first so user symbol renames never break analysis.
   */
  public static long provedThreadOffset(Program program, String role) {
    if (program == null || role == null) return -1;
    var stored = loadThreadRoles(program);
    if (stored != null) {
      if (stored.conflicted().contains(role)) return -1;
      Long offset = stored.roles().get(role);
      if (offset != null && offset >= 0) return offset;
      return importedThreadSymbolOffset(program, role, true);
    }
    return importedThreadSymbolOffset(program, role, false);
  }

  private static long importedThreadSymbolOffset(Program program, String role, boolean importedOnly) {
    var block = program.getMemory().getBlock("DartSlots_THR");
    if (block == null) return -1;
    var table = program.getSymbolTable();
    long found = -1;
    for (var symbol : table.getSymbols(role)) {
      if (!block.contains(symbol.getAddress())) continue;
      if (importedOnly && symbol.getSource() != SourceType.IMPORTED) continue;
      long offset = symbol.getAddress().getOffset();
      if (found >= 0 && found != offset) return -1;
      found = offset;
    }
    return found;
  }

  /** Observe fixed THR accesses without a snapshot layout or b4a export.
   * Only address arithmetic inside one decoded instruction is followed. Structural
   * machine-code idioms prove unique Thread roles and revoke stale roles on conflict.
   */
  public static int publishThreadAccesses(Program program, AddressSetView region,
      TaskMonitor monitor) throws IOException, CancelledException {
    var thr = program.getRegister("THR");
    if (thr == null) return 0;
    var gdt = program.getRegister("GDT");
    var target = DartTarget.of(program);
    var root = new Varnode(thr.getAddress(), thr.getMinimumByteSize());
    var accesses = new LinkedHashMap<Long, List<ThreadAccess>>();
    var roleCandidates = new LinkedHashMap<String, Map<Long, Integer>>();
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
                roleCandidates.computeIfAbsent(role, unused -> new HashMap<>())
                    .merge(offset, 1, Integer::sum);
              }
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
    if (accesses.isEmpty()) return 0;

    var scanProved = new LinkedHashMap<String, Long>();
    var scanConflicted = new LinkedHashSet<String>();
    var claimedOffsets = new HashMap<Long, String>();
    for (var entry : roleCandidates.entrySet()) {
      String role = entry.getKey();
      var counts = entry.getValue();
      if (counts.size() == 1) {
        long offset = counts.keySet().iterator().next();
        claimRole(role, offset, claimedOffsets, scanProved, scanConflicted);
      } else if ("stack_overflow_stub".equals(role) && counts.size() == 2) {
        var sorted = counts.keySet().stream().sorted().toList();
        long lo = sorted.get(0), hi = sorted.get(1);
        if (hi - lo == 8) {
          long primary = counts.get(lo) >= counts.get(hi) ? lo : hi;
          long alt = primary == lo ? hi : lo;
          claimRole("stack_overflow_stub", primary, claimedOffsets, scanProved, scanConflicted);
          claimRole("stack_overflow_stub_alt", alt, claimedOffsets, scanProved, scanConflicted);
        } else {
          scanConflicted.add(role);
        }
      } else if (counts.size() > 1) {
        scanConflicted.add(role);
      }
    }

    var stored = loadThreadRoles(program);
    if (stored == null) {
      stored = new StoredThreadRoles(new LinkedHashMap<>(), new LinkedHashSet<>());
    }
    var revoked = mergeAndRevoke(stored, scanProved, scanConflicted);
    saveThreadRoles(program, stored);

    var provedByOffset = new HashMap<Long, String>();
    for (var entry : stored.roles().entrySet()) {
      provedByOffset.put(entry.getValue(), entry.getKey());
    }
    Address start = DartSlotViews.exportedStructure(program, "DartThread", length, monitor);
    try {
      for (var rev : revoked.entrySet()) {
        if (rev.getKey() < 0 || rev.getKey() >= length) continue;
        Address revAddr = start.add(rev.getKey());
        var primary = program.getSymbolTable().getPrimarySymbol(revAddr);
        if (primary != null && primary.getSource() == SourceType.ANALYSIS
            && primary.getName().equals(DartNamespaces.clean(rev.getValue()))) {
          primary.setName("offset_" + Long.toHexString(rev.getKey()), SourceType.ANALYSIS);
        }
      }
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
          if (DartSlotViews.linkSlotReference(program, access.site(), slotTarget, access.type(), "THR")) {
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

  private static Map<Long, String> mergeAndRevoke(StoredThreadRoles stored,
      Map<String, Long> scanProved, Set<String> scanConflicted) {
    var revoked = new LinkedHashMap<Long, String>();
    for (String conflictedRole : scanConflicted) {
      stored.conflicted().add(conflictedRole);
      Long previousOffset = stored.roles().remove(conflictedRole);
      if (previousOffset != null) revoked.put(previousOffset, conflictedRole);
    }
    for (var entry : scanProved.entrySet()) {
      String role = entry.getKey();
      long offset = entry.getValue();
      if (stored.conflicted().contains(role)) continue;
      Long existingOffset = stored.roles().get(role);
      if (existingOffset != null && existingOffset != offset) {
        stored.roles().remove(role);
        stored.conflicted().add(role);
        revoked.put(existingOffset, role);
        continue;
      }
      String collidingRole = null;
      for (var existing : stored.roles().entrySet()) {
        if (existing.getValue() == offset && !existing.getKey().equals(role)) {
          collidingRole = existing.getKey();
          break;
        }
      }
      if (collidingRole != null) {
        stored.roles().remove(collidingRole);
        stored.conflicted().add(collidingRole);
        stored.conflicted().add(role);
        revoked.put(offset, collidingRole);
        continue;
      }
      stored.roles().put(role, offset);
    }
    return revoked;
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
    if (proved.isEmpty()) return;
    var dtm = program.getDataTypeManager();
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
      case "stack_limit", "top", "end" -> PointerDataType.dataType;
      case "write_barrier_mask" -> UnsignedIntegerDataType.dataType;
      case "heap_base" -> UnsignedLongLongDataType.dataType;
      case "dispatch_table" -> dispatchPtr;
      case "field_table_values" -> staticTables.normal() != null
          ? staticTables.normal() : new PointerDataType(tagged, dtm);
      case "shared_field_table_values" -> staticTables.shared() != null
          ? staticTables.shared() : new PointerDataType(tagged, dtm);
      case "null_object", "sentinel" -> tagged;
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
    return new PointerDataType(struct, dtm);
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
