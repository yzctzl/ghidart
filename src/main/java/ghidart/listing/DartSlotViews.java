package ghidart.listing;

import ghidart.snapshot.DartObjectGraph;
import ghidart.analysis.DartPoolReferences;
import ghidra.program.model.address.Address;
import ghidart.datatype.DartSlotDataType;
import ghidra.program.model.data.Undefined;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Namespace;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import java.io.IOException;
import java.util.HashMap;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;

/** Named THR/PP offset models with native use-site XREFs, not runtime heap images.
 *
 * Non-loaded overlays give each field a readable coordinate (THR:offset or
 * PP:offset). Bytes stay uninitialized: a snapshot reference ID is not a runtime
 * pointer or a constant value. Only proved accesses reference these models;
 * object relationships remain in DartObjectGraph. L3's global PP view is reused
 * when L2 supplies its exact pool identity, avoiding a second set of slots.
 */
public final class DartSlotViews {
  private DartSlotViews() {}

  public static Address exportedStructure(Program program, String structure, long length,
      TaskMonitor monitor) throws IOException, CancelledException {
    if (!structure.equals("DartThread") && !structure.equals("DartObjectPool")) return null;
    return model(program, structure.equals("DartThread") ? "THR" : "PP", length, monitor);
  }

  /** Coordinate a proved two-level THR access without guessing Thread layout.
   * Reads and writes to the same pointer field/offset share a native XREF target.
   * No static-field-table identity or initial snapshot value is inferred here.
   */
  public static Address indirectSlot(Program program, long pointer, long offset, int width,
      TaskMonitor monitor) throws IOException, CancelledException {
    if (offset < 0 || offset > 0x1000000 || offset % 8 != 0 || width < 1 || width > 8) return null;
    String table = "THR_" + Long.toHexString(pointer);
    Address start = model(program, table, offset + Math.max(8, width), monitor);
    Address slot = start.add(offset);
    try {
      Namespace thr = DartNamespaces.runtimeSlot(program, "THR", SourceType.ANALYSIS);
      Namespace owner = DartNamespaces.namespace(program, thr,
          "pointer_" + Long.toHexString(pointer), false, SourceType.ANALYSIS);
      slot(program, slot, owner, "slot_" + offset / 8,
          "THR[+0x" + Long.toHexString(pointer) + "] +0x" + Long.toHexString(offset)
              + "; live indirect value; not a snapshot constant", SourceType.ANALYSIS);
      return slot;
    } catch (IOException e) { throw e; }
    catch (Exception e) { throw new IOException("Cannot describe indirect THR slot", e); }
  }

  private static Address model(Program program, String name, long length, TaskMonitor monitor)
      throws IOException, CancelledException {
    monitor.checkCancelled();
    String blockName = "DartSlots_" + name;
    var block = program.getMemory().getBlock(blockName);
    if (block != null && (!block.isArtificial() || block.isLoaded() || block.isInitialized()
        || !block.getStart().getAddressSpace().isOverlaySpace())) {
      throw new IOException("Unowned or modified Dart slot model: " + name);
    }
    try {
      if (block == null) {
        if (program.getAddressFactory().getAddressSpace(name) != null) {
          throw new IOException("Model address-space name already in use: " + name);
        }
        var zero = program.getAddressFactory().getAddressSpace("OTHER").getAddress(0);
        block = program.getMemory().createUninitializedBlock(name, zero, length, true);
        block.setName(blockName);
        block.setArtificial(true);
        block.setRead(true);
        block.setWrite(false);
        block.setExecute(false);
        block.setComment("Dart offset model, NOT runtime memory. No debugger mapping or constant bytes.");
      } else if (block.getSize() < length) {
        if (!block.isArtificial() || block.isInitialized()) throw new IOException("Modified Dart slot model: " + name);
        var tail = program.getMemory().createUninitializedBlock(blockName + "_tail",
            block.getEnd().add(1), length - block.getSize(), false);
        tail.setArtificial(true);
        tail.setRead(true);
        tail.setWrite(false);
        tail.setExecute(false);
        block = program.getMemory().join(block, tail);
      }
      return block.getStart();
    } catch (IOException e) {
      throw e;
    } catch (Exception e) {
      throw new IOException("Cannot publish " + name + " offset model", e);
    }
  }

  public static Namespace exportedOwner(Program program, String structure) throws Exception {
    Namespace owner = DartNamespaces.runtimeSlot(program,
        structure.equals("DartThread") ? "THR" : "PP", SourceType.ANALYSIS);
    return structure.equals("DartThread") ? owner
        : DartNamespaces.namespace(program, owner, "Export", false, SourceType.ANALYSIS);
  }

  public static void slot(Program program, Address address, Namespace owner, String name,
      String description, SourceType source) throws IOException {
    try {
      defineAnchor(program, address);
      var primary = program.getSymbolTable().getPrimarySymbol(address);
      if (primary == null || primary.getSource() == SourceType.DEFAULT) {
        program.getSymbolTable().createLabel(address, DartNamespaces.clean(name), owner, source);
      } else if (primary.getSource() != SourceType.USER_DEFINED) {
        if (source == SourceType.IMPORTED) {
          if (!primary.getParentNamespace().getName().equals("Export")) owner = primary.getParentNamespace();
          primary.setNameAndNamespace(DartNamespaces.clean(name), owner, source);
        } else if (primary.getSource() == SourceType.ANALYSIS
            && !name.startsWith("offset_")
            && (primary.getName().equals("offset_" + Long.toHexString(address.getOffset()))
                || (primary.getName().startsWith("slot_") && name.startsWith("slot_")
                    && !primary.getName().equals(DartNamespaces.clean(name))))) {
          primary.setName(DartNamespaces.clean(name), source);
        } else if (primary.getParentNamespace().equals(owner) == false
            && primary.getParentNamespace().getName().equals("Export")) {
          primary.setNamespace(owner);
        }
      }
      String existingComment = program.getListing().getComment(CommentType.EOL, address);
      String fullComment = "Offset model; not runtime memory. " + description;
      if (existingComment == null
          || (source == SourceType.ANALYSIS
              && existingComment.startsWith("Offset model; not runtime memory. ")
              && !existingComment.equals(fullComment))) {
        program.getListing().setComment(address, CommentType.EOL, fullComment);
      }
    } catch (Exception e) {
      throw new IOException("Cannot describe Dart slot " + address, e);
    }
  }

  private static void defineAnchor(Program program, Address address) throws Exception {
    var data = program.getListing().getDefinedDataContaining(address);
    if (data != null && Undefined.isUndefined(data.getDataType())) {
      // These owned model bytes have never represented live memory. Keep names,
      // comments and incoming XREFs while replacing the old ?? representation.
      program.getListing().clearCodeUnits(data.getMinAddress(), data.getMaxAddress(), false);
      data = null;
    }
    if (data == null) program.getListing().createData(address, new DartSlotDataType());
  }

  public static void upgradeAnchors(Program program, TaskMonitor monitor) throws IOException, CancelledException {
    if (program.getOptions("ghidart").getInt("slotValuePresentation", 0) == 1) return;
    try {
      for (var block : program.getMemory().getBlocks()) {
        if (!block.getName().startsWith("DartSlots_") || !block.isArtificial()) continue;
        var range = new ghidra.program.model.address.AddressSet(block.getStart(), block.getEnd());
        var data = program.getListing().getDefinedData(range, true);
        var addresses = new ArrayList<Address>();
        while (data.hasNext()) addresses.add(data.next().getAddress());
        monitor.initialize(addresses.size(), "Updating Dart slot value display");
        for (Address address : addresses) {
          monitor.checkCancelled();
          defineAnchor(program, address);
          monitor.increment();
        }
      }
      program.getOptions("ghidart").setInt("slotValuePresentation", 1);
    } catch (CancelledException e) { throw e; }
    catch (Exception e) { throw new IOException("Cannot update Dart slot display", e); }
  }

  /** A bounded user-facing description, shared by model data and use sites.
   * Snapshot values remain explicitly initial values; Thread values are live
   * process state. This routine does not dereference a fabricated heap pointer.
   */
  public static String summary(Program program, Address model) {
    var block = program.getMemory().getBlock(model);
    if (block == null || !block.getName().startsWith("DartSlots_")) return "";
    var symbol = program.getSymbolTable().getPrimarySymbol(model);
    String name = symbol == null ? "offset_" + Long.toHexString(model.getOffset()) : symbol.getName();
    if (block.getName().equals("DartSlots_THR")) {
      return "THR+0x" + Long.toHexString(model.getOffset()) + " (" + name + "): runtime value";
    }
    if (block.getName().startsWith("DartSlots_THR_")) {
      return "THR[+0x" + block.getName().substring("DartSlots_THR_".length())
          + "] +0x" + Long.toHexString(model.getOffset()) + " (" + name + "): runtime value";
    }
    var resolved = ghidart.snapshot.DartPoolValues.resolve(program, model);
    if (resolved != null) {
      return "PP+0x" + Long.toHexString(model.getOffset()) + " [pool " + resolved.poolRef()
          + ", slot " + resolved.index() + "] initial: " + resolved.summary();
    }
    Address record = forRecord(program, model);
    if (record != null) {
      var facts = program.getUsrPropertyManager().getStringPropertyMap(DartObjectGraph.FACTS);
      String stored = facts == null ? null : facts.getString(record);
      if (stored != null) {
        var slot = com.google.gson.JsonParser.parseString(stored).getAsJsonObject();
        if (slot.has("poolRef") && slot.has("index")) {
          String prefix = "PP+0x" + Long.toHexString(model.getOffset()) + " [pool "
              + slot.get("poolRef").getAsInt() + ", slot " + slot.get("index").getAsInt() + "] initial: ";
          if (slot.has("kind") && slot.get("kind").getAsString().equals("IMMEDIATE")) {
            return prefix + "0x" + Long.toHexString(slot.get("imm").getAsLong());
          }
          for (var edge : DartObjectGraph.from(program, record)) {
            var data = program.getListing().getDataAt(edge.getToAddress());
            if (data != null && data.hasStringValue()) {
              String value = String.valueOf(data.getValue());
              int end = value.offsetByCodePoints(0, Math.min(80, value.codePointCount(0, value.length())));
              return prefix + "String " + new com.google.gson.Gson().toJson(value.substring(0, end))
                  + (end < value.length() ? "…" : "");
            }
          }
          String text = program.getListing().getComment(CommentType.EOL, record);
          return prefix + (text == null ? slot.get("kind").getAsString()
              : text.replaceFirst("^PP\\+0x[0-9a-f]+ \\[\\d+\\] ", ""));
        }
      }
    }
    String exportedText = exportedString(program, model, false);
    if (exportedText != null) {
      int end = exportedText.offsetByCodePoints(0, Math.min(80,
          exportedText.codePointCount(0, exportedText.length())));
      return "PP+0x" + Long.toHexString(model.getOffset()) + " initial: String "
          + new com.google.gson.Gson().toJson(exportedText.substring(0, end))
          + (end < exportedText.length() ? "…" : "");
    }
    for (var link : DartObjectGraph.from(program, model)) {
      var nameOfClass = DartObjectGraph.name(program, link.getToAddress());
      if (nameOfClass != null && nameOfClass.startsWith("Class ")) {
        return "PP+0x" + Long.toHexString(model.getOffset()) + " initial: " + nameOfClass;
      }
    }
    String text = program.getListing().getComment(CommentType.EOL, model);
    return "PP+0x" + Long.toHexString(model.getOffset()) + " (" + name + ")"
        + (text == null ? ": value unavailable" : ": " + text.replace("Offset model; not runtime memory. ", ""));
  }

  public static String exportedString(Program program, Address model, boolean stableOnly) {
    return ghidart.importer.B4aFacts.exportedString(program, model, stableOnly);
  }

  public static void dataReference(Program program, Address from, Address to) {
    var references = program.getReferenceManager();
    if (references.getReference(from, to, -1) == null) {
      references.addMemoryReference(from, to, RefType.DATA, SourceType.ANALYSIS, -1);
    }
  }

  /** Attach a DATA reference on operand 0 of a Data anchor (e.g. a PP dart_slot)
   * so double-clicking its value column in Listing navigates directly to {@code to}.
   * Migrates any legacy mnemonic (-1) analysis reference to the same target.
   */
  public static void operandDataReference(Program program, Address from, Address to) {
    var references = program.getReferenceManager();
    if (references.getReference(from, to, 0) != null) return;
    var legacy = references.getReference(from, to, -1);
    if (legacy != null && legacy.getSource() == SourceType.ANALYSIS) {
      references.delete(legacy);
    }
    references.addMemoryReference(from, to, RefType.DATA, SourceType.ANALYSIS, 0);
  }

  public static List<String> at(Program program, Address address) {
    var lines = new java.util.LinkedHashSet<String>();
    String own = summary(program, address);
    if (!own.isEmpty()) lines.add(own);
    for (var ref : program.getReferenceManager().getReferencesFrom(address)) {
      if (!ref.getReferenceType().isRead() && !ref.getReferenceType().isWrite()) continue;
      String value = summary(program, ref.getToAddress());
      if (!value.isEmpty()) lines.add(value);
    }
    return List.copyOf(lines);
  }

  private static final String THREAD_ROLES_OPTION = "threadRoles";
  private static final com.google.gson.Gson JSON = new com.google.gson.Gson();

  private record StoredThreadRoles(Map<String, Long> roles, java.util.Set<String> conflicted) {}

  private static StoredThreadRoles loadThreadRoles(Program program) {
    String raw = program.getOptions("ghidart").getString(THREAD_ROLES_OPTION, null);
    if (raw == null || raw.isEmpty()) return null;
    try {
      var obj = com.google.gson.JsonParser.parseString(raw).getAsJsonObject();
      var roles = new LinkedHashMap<String, Long>();
      if (obj.has("roles") && obj.get("roles").isJsonObject()) {
        for (var e : obj.getAsJsonObject("roles").entrySet()) {
          if (e.getValue().isJsonPrimitive() && e.getValue().getAsJsonPrimitive().isNumber()) {
            roles.put(e.getKey(), e.getValue().getAsLong());
          }
        }
      }
      var conflicted = new java.util.LinkedHashSet<String>();
      if (obj.has("conflicted") && obj.get("conflicted").isJsonArray()) {
        for (var elem : obj.getAsJsonArray("conflicted")) {
          if (elem.isJsonPrimitive()) conflicted.add(elem.getAsString());
        }
      }
      return new StoredThreadRoles(roles, conflicted);
    } catch (RuntimeException e) {
      return new StoredThreadRoles(new LinkedHashMap<>(), new java.util.LinkedHashSet<>());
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
      state = new StoredThreadRoles(new LinkedHashMap<>(), new java.util.LinkedHashSet<>());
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
      // Also honor b4a-imported DartThread fields without trusting arbitrary ANALYSIS/USER renames.
      return importedThreadSymbolOffset(program, role, true);
    }
    // Legacy pre-upgrade DB fallback when structured threadRoles has not been persisted yet.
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

  private record ThreadAccess(Address site, RefType type, int width) {}

  /** Observe fixed THR accesses without a snapshot layout or b4a export.
   * Only address arithmetic inside one decoded instruction is followed. Loads
   * are not evaluated, indexed addresses are unknown, and no field type/name is
   * guessed. Structural machine-code idioms may name uniquely proved roles
   * (stack_limit, write_barrier_mask, heap_base, dispatch_table, null_object).
   */
  public static int publishThreadAccesses(Program program, AddressSetView region,
      TaskMonitor monitor) throws IOException, CancelledException {
    var thr = program.getRegister("THR");
    if (thr == null) return 0;
    var gdt = program.getRegister("GDT");
    var target = ghidart.target.DartTarget.of(program);
    var root = new Varnode(thr.getAddress(), thr.getMinimumByteSize());
    var accesses = new LinkedHashMap<Long, List<ThreadAccess>>();
    var roleCandidates = new LinkedHashMap<String, java.util.Map<Long, Integer>>();
    var gdtFunctions = new java.util.LinkedHashSet<ghidra.program.model.listing.Function>();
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
              String role = target == ghidart.target.DartTarget.X64
                  ? ghidart.analysis.DartX64Helpers.proveThreadRole(instruction, offset)
                  : target == ghidart.target.DartTarget.ARM64
                      ? ghidart.analysis.DartArm64Helpers.proveThreadRole(instruction, offset)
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
        // Partial writes also invalidate an overlapping register expression.
        offsets.keySet().removeIf(value -> value.getAddress().getAddressSpace().equals(output.getAddress().getAddressSpace())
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
    var scanConflicted = new java.util.LinkedHashSet<String>();
    var claimedOffsets = new HashMap<Long, String>();
    for (var entry : roleCandidates.entrySet()) {
      String role = entry.getKey();
      var counts = entry.getValue();
      if (counts.size() == 1) {
        long offset = counts.keySet().iterator().next();
        String prior = claimedOffsets.putIfAbsent(offset, role);
        if (prior != null && !prior.equals(role)) {
          scanConflicted.add(role);
          scanConflicted.add(prior);
          scanProved.remove(prior);
        } else {
          scanProved.put(role, offset);
        }
      } else if ("stack_overflow_stub".equals(role) && counts.size() == 2) {
        // Dart VM stores adjacent without_fpu_regs and with_fpu_regs stack-overflow entry points.
        var sorted = counts.keySet().stream().sorted().toList();
        long lo = sorted.get(0), hi = sorted.get(1);
        if (hi - lo == 8) {
          long primary = counts.get(lo) >= counts.get(hi) ? lo : hi;
          long alt = primary == lo ? hi : lo;
          for (var pair : List.of(
              java.util.Map.entry("stack_overflow_stub", primary),
              java.util.Map.entry("stack_overflow_stub_alt", alt))) {
            String prior = claimedOffsets.putIfAbsent(pair.getValue(), pair.getKey());
            if (prior != null && !prior.equals(pair.getKey())) {
              scanConflicted.add(pair.getKey());
              scanConflicted.add(prior);
              scanProved.remove(prior);
            } else {
              scanProved.put(pair.getKey(), pair.getValue());
            }
          }
        } else {
          scanConflicted.add(role);
        }
      } else if (counts.size() > 1) {
        scanConflicted.add(role);
      }
    }

    // Merge into structured threadRoles and revoke any previously proved role that now conflicts.
    var stored = loadThreadRoles(program);
    if (stored == null) {
      stored = new StoredThreadRoles(new LinkedHashMap<>(), new java.util.LinkedHashSet<>());
    }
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
    saveThreadRoles(program, stored);

    var provedRoles = new HashMap<Long, String>();
    for (var entry : stored.roles().entrySet()) {
      provedRoles.put(entry.getValue(), entry.getKey());
    }
    Address start = model(program, "THR", length, monitor);
    try {
      // Revert stale ANALYSIS symbols for revoked roles back to offset_<hex> (preserving user/imported edits).
      for (var rev : revoked.entrySet()) {
        if (rev.getKey() < 0 || rev.getKey() >= length) continue;
        Address revAddr = start.add(rev.getKey());
        var primary = program.getSymbolTable().getPrimarySymbol(revAddr);
        if (primary != null && primary.getSource() == SourceType.ANALYSIS
            && primary.getName().equals(DartNamespaces.clean(rev.getValue()))) {
          primary.setName("offset_" + Long.toHexString(rev.getKey()), SourceType.ANALYSIS);
        }
      }
      Namespace owner = exportedOwner(program, "DartThread");
      var touchedFunctions = new java.util.LinkedHashSet<ghidra.program.model.listing.Function>();
      int references = 0;
      for (var entry : accesses.entrySet()) {
        monitor.checkCancelled();
        Address slotTarget = start.add(entry.getKey());
        String widths = entry.getValue().stream().map(access -> access.width()).distinct().sorted()
            .map(Object::toString).collect(java.util.stream.Collectors.joining(", "));
        String role = provedRoles.get(entry.getKey());
        String label = role != null ? role : "offset_" + Long.toHexString(entry.getKey());
        String desc = role != null
            ? "Structurally proved THR role (" + role + "); access widths " + widths + "."
            : "Observed THR byte offset; access widths " + widths + ". Field layout unknown.";
        slot(program, slotTarget, owner, label, desc, SourceType.ANALYSIS);
        for (var access : entry.getValue()) {
          if (linkSlotReference(program, access.site(), slotTarget, access.type(), "THR")) {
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

  /** Publish a sparse /Dart/DartThread structure containing ONLY uniquely proved
   * THR roles from DartSlots_THR. Unproved offsets remain undefined padding.
   */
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
    var category = new ghidra.program.model.data.CategoryPath("/Dart");
    var tagged = dtm.getDataType(category, "DartTagged64");
    if (tagged == null || tagged.getLength() != 8) {
      tagged = ghidra.program.model.data.UnsignedLongLongDataType.dataType;
    }
    var target = ghidart.target.DartTarget.of(program);
    var voidFn = new ghidra.program.model.data.FunctionDefinitionDataType(category, "dart_void_fn", dtm);
    voidFn.setReturnType(ghidra.program.model.data.VoidDataType.dataType);
    var resolvedVoidFn = dtm.addDataType(voidFn, ghidra.program.model.data.DataTypeConflictHandler.REPLACE_HANDLER);
    var guardFn = new ghidra.program.model.data.FunctionDefinitionDataType(category, "dart_stack_check_fn", dtm);
    guardFn.setReturnType(ghidra.program.model.data.VoidDataType.dataType);
    String guardCc = target == ghidart.target.DartTarget.ARM64
        ? "__dart_arm64_guard" : "__dart_guard";
    if (program.getCompilerSpec().getCallingConvention(guardCc) != null) {
      try {
        guardFn.setCallingConvention(guardCc);
      } catch (ghidra.util.exception.InvalidInputException ignored) {
      }
    }
    var resolvedGuardFn = dtm.addDataType(guardFn, ghidra.program.model.data.DataTypeConflictHandler.REPLACE_HANDLER);
    var dispatchPtr = dispatchTablePointerType(program);
    var staticTables = publishStaticFieldTables(program, category, tagged);

    int size = (int) Math.min(Math.max(0L, observedLength), 0x40000L);
    for (var entry : proved.entrySet()) {
      int width = "write_barrier_mask".equals(entry.getKey()) ? 4 : 8;
      size = Math.max(size, (int) entry.getValue().longValue() + width);
    }
    size = (size + 7) & ~7;
    var struct = new ghidra.program.model.data.StructureDataType(category, "DartThread", size, dtm);
    struct.setDescription("Structurally proved Dart Thread fields only; unproved offsets stay undefined.");
    for (var entry : proved.entrySet()) {
      String role = entry.getKey();
      int off = entry.getValue().intValue();
      ghidra.program.model.data.DataType fieldType;
      if (role.startsWith("write_barrier_wrapper_")) {
        String reg = role.substring("write_barrier_wrapper_".length());
        String cc = (target == ghidart.target.DartTarget.ARM64 ? "__dart_arm64_barrier_" : "__dart_barrier_") + reg;
        List<String> params = "RAX".equals(reg) || "x0".equals(reg) ? List.of("value") : List.of("value", "object");
        fieldType = barrierFnPointerType(program, category, dtm, "dart_barrier_" + reg + "_fn", cc, params, resolvedVoidFn);
      } else {
        fieldType = switch (role) {
          case "stack_limit", "top", "end" -> ghidra.program.model.data.PointerDataType.dataType;
          case "write_barrier_mask" -> ghidra.program.model.data.UnsignedIntegerDataType.dataType;
          case "heap_base" -> ghidra.program.model.data.UnsignedLongLongDataType.dataType;
          case "dispatch_table" -> dispatchPtr;
          case "field_table_values" -> staticTables.normal() != null
              ? staticTables.normal() : new ghidra.program.model.data.PointerDataType(tagged, dtm);
          case "shared_field_table_values" -> staticTables.shared() != null
              ? staticTables.shared() : new ghidra.program.model.data.PointerDataType(tagged, dtm);
          case "null_object", "sentinel" -> tagged;
          case "stack_overflow_stub", "stack_overflow_stub_alt" ->
              new ghidra.program.model.data.PointerDataType(resolvedGuardFn, dtm);
          case "write_barrier_entry" -> target == ghidart.target.DartTarget.X64
              ? barrierFnPointerType(program, category, dtm, "dart_write_barrier_fn",
                  "__dart_barrier_RDX", List.of("value", "object"), resolvedVoidFn)
              : new ghidra.program.model.data.PointerDataType(resolvedVoidFn, dtm);
          case "array_write_barrier_entry" -> barrierFnPointerType(program, category, dtm,
              "dart_array_write_barrier_fn",
              target == ghidart.target.DartTarget.ARM64 ? "__dart_arm64_array_barrier" : "__dart_array_barrier",
              List.of("value", "object", "slot"), resolvedVoidFn);
          default -> ghidra.program.model.data.UnsignedLongLongDataType.dataType;
        };
      }
      struct.replaceAtOffset(off, fieldType, fieldType.getLength(), role, "Structurally proved THR role");
    }
    dtm.addDataType(struct, ghidra.program.model.data.DataTypeConflictHandler.REPLACE_HANDLER);
  }

  private static ghidra.program.model.data.DataType barrierFnPointerType(Program program,
      ghidra.program.model.data.CategoryPath category, ghidra.program.model.data.DataTypeManager dtm,
      String typeName, String ccName, List<String> paramNames,
      ghidra.program.model.data.DataType fallbackVoidFn) {
    if (program.getCompilerSpec().getCallingConvention(ccName) == null) {
      return new ghidra.program.model.data.PointerDataType(fallbackVoidFn, dtm);
    }
    var fn = new ghidra.program.model.data.FunctionDefinitionDataType(category, typeName, dtm);
    fn.setReturnType(ghidra.program.model.data.VoidDataType.dataType);
    var args = new ghidra.program.model.data.ParameterDefinition[paramNames.size()];
    for (int i = 0; i < paramNames.size(); i++) {
      args[i] = new ghidra.program.model.data.ParameterDefinitionImpl(
          paramNames.get(i), ghidra.program.model.data.Undefined8DataType.dataType, null);
    }
    fn.setArguments(args);
    try {
      fn.setCallingConvention(ccName);
    } catch (ghidra.util.exception.InvalidInputException ignored) {
      return new ghidra.program.model.data.PointerDataType(fallbackVoidFn, dtm);
    }
    var resolved = dtm.addDataType(fn, ghidra.program.model.data.DataTypeConflictHandler.REPLACE_HANDLER);
    return new ghidra.program.model.data.PointerDataType(resolved, dtm);
  }

  private record StaticFieldTables(ghidra.program.model.data.DataType normal,
      ghidra.program.model.data.DataType shared) {}

  private record StaticFieldEntry(String memberName, String comment) {}

  /** Build /Dart/DartStaticFieldTable and /Dart/DartSharedStaticFieldTable
   * structures from persisted L2 static Field facts so F5 renders
   * {@code THR->field_table_values->Owner_fieldName} instead of raw index offsets.
   */
  private static StaticFieldTables publishStaticFieldTables(Program program,
      ghidra.program.model.data.CategoryPath category, ghidra.program.model.data.DataType tagged) {
    var facts = program.getUsrPropertyManager().getStringPropertyMap(DartObjectGraph.FACTS);
    if (facts == null) return new StaticFieldTables(null, null);
    var names = program.getUsrPropertyManager().getStringPropertyMap("ghidart.objects.names");
    var normalFields = new java.util.TreeMap<Integer, StaticFieldEntry>();
    var sharedFields = new java.util.TreeMap<Integer, StaticFieldEntry>();
    final int maxAllowedId = 65535;
    var iter = facts.getPropertyIterator();
    while (iter.hasNext()) {
      Address addr = iter.next();
      String raw = facts.getString(addr);
      if (raw == null || !raw.contains("\"isStatic\":true")) continue;
      com.google.gson.JsonObject obj;
      try {
        obj = com.google.gson.JsonParser.parseString(raw).getAsJsonObject();
      } catch (RuntimeException e) {
        continue;
      }
      if (!obj.has("storage") || !obj.get("storage").isJsonObject()) continue;
      var st = obj.getAsJsonObject("storage");
      if (!st.has("isStatic") || !st.get("isStatic").getAsBoolean()) continue;
      if (!st.has("offsetOrId") || !st.get("offsetOrId").isJsonPrimitive()) continue;
      long idLong = st.get("offsetOrId").getAsLong();
      if (idLong < 0 || idLong > maxAllowedId) continue;
      int id = (int) idLong;
      boolean shared = st.has("shared") && st.get("shared").getAsBoolean();

      String rawFieldName = names == null ? null : names.getString(addr);
      if (rawFieldName != null && rawFieldName.startsWith("Field ")) {
        rawFieldName = rawFieldName.substring(6);
      }
      if (rawFieldName == null || rawFieldName.isBlank()) rawFieldName = "static_" + id;
      String cleanField = stripPrivateKey(rawFieldName);

      String fullOwner = null;
      String shortOwner = "";
      int ownerRef = -1;
      if (obj.has("object") && obj.get("object").isJsonObject()) {
        var o = obj.getAsJsonObject("object");
        if (o.has("ownerRefId")) ownerRef = o.get("ownerRefId").getAsInt();
      }
      if (ownerRef <= 0 && obj.has("declaration") && obj.get("declaration").isJsonObject()) {
        var d = obj.getAsJsonObject("declaration");
        if (d.has("ownerRefId")) ownerRef = d.get("ownerRefId").getAsInt();
      }
      if (ownerRef > 0 && names != null) {
        var block = program.getMemory().getBlock(addr);
        if (block != null) {
          Address ownerAddr = block.getStart().add((long) ownerRef * 8L);
          String rawOwner = names.getString(ownerAddr);
          if (rawOwner != null) {
            if (rawOwner.startsWith("Class ")) {
              fullOwner = rawOwner.substring(6);
              shortOwner = stripPrivateKey(trailingSegment(fullOwner));
            } else if (rawOwner.startsWith("Library ")) {
              fullOwner = rawOwner.substring(8);
              String seg = trailingSegment(fullOwner);
              if (seg.endsWith(".dart")) seg = seg.substring(0, seg.length() - 5);
              shortOwner = stripPrivateKey(seg);
            }
          }
        }
      }

      String memberBase = shortOwner.isEmpty() ? cleanField : shortOwner + "_" + cleanField;
      String member = sanitizeStructMember(memberBase, id);
      String comment = (fullOwner != null ? fullOwner + "." : "") + rawFieldName
          + " [" + (shared ? "shared static #" : "static #") + id + "]";
      var targetMap = shared ? sharedFields : normalFields;
      // Prefer isolate-scope definitions over earlier vm-scope records if both exist.
      targetMap.put(id, new StaticFieldEntry(member, comment));
    }
    var dtm = program.getDataTypeManager();
    var normalPtr = buildStaticFieldTableStruct(dtm, category, "DartStaticFieldTable", tagged, normalFields);
    var sharedPtr = buildStaticFieldTableStruct(dtm, category, "DartSharedStaticFieldTable", tagged, sharedFields);
    return new StaticFieldTables(normalPtr, sharedPtr);
  }

  private static ghidra.program.model.data.DataType buildStaticFieldTableStruct(
      ghidra.program.model.data.DataTypeManager dtm,
      ghidra.program.model.data.CategoryPath category,
      String structName,
      ghidra.program.model.data.DataType tagged,
      java.util.TreeMap<Integer, StaticFieldEntry> entries) {
    if (entries.isEmpty()) return null;
    int maxId = entries.lastKey();
    int structSize = (maxId + 1) * 8;
    var struct = new ghidra.program.model.data.StructureDataType(category, structName, structSize, dtm);
    struct.setDescription("Dart L2 static field table (" + entries.size() + " named static fields; slot offset = id * 8).");
    var usedNames = new java.util.HashSet<String>();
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
    var resolved = dtm.addDataType(struct, ghidra.program.model.data.DataTypeConflictHandler.REPLACE_HANDLER);
    return new ghidra.program.model.data.PointerDataType(resolved, dtm);
  }

  private static String trailingSegment(String qualified) {
    if (qualified == null || qualified.isEmpty()) return "";
    int sep = qualified.lastIndexOf("::");
    return sep >= 0 ? qualified.substring(sep + 2) : qualified;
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

  /** Return DartThread* when /Dart/DartThread has at least one proved field. */
  public static ghidra.program.model.data.DataType threadPointerType(Program program) {
    var dtm = program.getDataTypeManager();
    var type = dtm.getDataType(new ghidra.program.model.data.CategoryPath("/Dart"), "DartThread");
    if (!(type instanceof ghidra.program.model.data.Structure struct) || struct.getNumDefinedComponents() == 0) {
      return null;
    }
    return new ghidra.program.model.data.PointerDataType(struct, dtm);
  }

  /** Return dart_dispatch_fn** for typing ARM64 GDT and x64 THR->dispatch_table. */
  public static ghidra.program.model.data.DataType dispatchTablePointerType(Program program) {
    var dtm = program.getDataTypeManager();
    var category = new ghidra.program.model.data.CategoryPath("/Dart");
    var resolved = dtm.getDataType(category, "dart_dispatch_fn");
    if (resolved == null) {
      var fn = new ghidra.program.model.data.FunctionDefinitionDataType(category, "dart_dispatch_fn", dtm);
      fn.setReturnType(ghidra.program.model.data.UnsignedLongLongDataType.dataType);
      resolved = dtm.addDataType(fn, ghidra.program.model.data.DataTypeConflictHandler.REPLACE_HANDLER);
    }
    var fnPtr = new ghidra.program.model.data.PointerDataType(resolved, dtm);
    return new ghidra.program.model.data.PointerDataType(fnPtr, dtm);
  }

  private static boolean readsRegister(ghidra.program.model.listing.Instruction instruction,
      ghidra.program.model.lang.Register register) {
    for (Object input : instruction.getInputObjects()) {
      if (register.equals(input)) return true;
    }
    return false;
  }

  /** Attach an analysis-owned local type for an ambient pinned Dart register
   * (such as THR or GDT) without colliding with existing or user-defined variables.
   */
  public static ghidra.program.model.listing.Variable attachAmbientRegister(Program program,
      ghidra.program.model.listing.Function function, ghidra.program.model.lang.Register register,
      ghidra.program.model.data.DataType type) {
    if (program == null || function == null || register == null || type == null
        || type.getLength() != register.getMinimumByteSize()) {
      return null;
    }
    try {
      var storage = new ghidra.program.model.listing.VariableStorage(program, register);
      for (var existing : function.getAllVariables()) {
        if (existing.getVariableStorage().equals(storage)
            || existing.getName().equals(register.getName())) return null;
      }
      return function.addLocalVariable(
          new ghidra.program.model.listing.LocalVariableImpl(register.getName(), 0, type, storage, program),
          SourceType.ANALYSIS);
    } catch (ghidra.util.exception.InvalidInputException | ghidra.util.exception.DuplicateNameException e) {
      return null;
    }
  }

  public static Address forRecord(Program program, Address record) {
    return DartObjectGraph.slotPeer(program, record);
  }

  public static void publishPools(Program program, DartPoolReferences.Source snapshot,
      Address anchor, TaskMonitor monitor) throws IOException, CancelledException {
    var objects = snapshot.objects();
    Integer global = objects.roots.references().get("object_store.global_object_pool");
    var sizes = new HashMap<Integer, Long>();
    var maxIndices = new HashMap<Integer, Integer>();
    for (var entry : objects.imagePoolEntries()) {
      sizes.merge(entry.poolRef, entry.byteOffsetFromUntaggedPool() + 8, Math::max);
      maxIndices.merge(entry.poolRef, entry.index, Math::max);
    }
    var bases = new HashMap<Integer, Address>();
    var owners = new HashMap<Integer, Namespace>();
    // These slots are a logical offset view, never executable/runtime memory.
    // One RESTORED notification refreshes the UI instead of enqueuing 100k+
    // synthetic CODE_ADDED records for every native instruction analyzer.
    // Real string data, instructions and function events are published outside
    // this scope and retain their normal incremental-analysis notifications.
    boolean events = program.isSendingEvents();
    program.setEventsEnabled(false);
    try {
      if (sizes.isEmpty()) return;
      var pp = DartNamespaces.runtimeSlot(program, "PP", SourceType.ANALYSIS);
      var scope = DartNamespaces.namespace(program, pp, snapshot.scope(), false, SourceType.ANALYSIS);
      for (var pool : sizes.entrySet()) {
        String name = !snapshot.scope().equals("vm") && pool.getKey().equals(global) ? "PP" : "PP_" + snapshot.scope() + "_" + pool.getKey();
        Address start = model(program, name, pool.getValue(), monitor);
        bases.put(pool.getKey(), start);
        owners.put(pool.getKey(), DartNamespaces.namespace(program, scope, "pool_" + pool.getKey(), false, SourceType.ANALYSIS));
      }
      var map = program.getUsrPropertyManager().getStringPropertyMap(DartObjectGraph.SLOT_RECORDS);
      if (map == null) map = program.getUsrPropertyManager().createStringPropertyMap(DartObjectGraph.SLOT_RECORDS);
      long position = objects.header.numObjects + 1L;
      monitor.initialize(objects.imagePoolEntries().size(), "Publishing named Dart PP slots");
      for (var entry : objects.imagePoolEntries()) {
        monitor.checkCancelled();
        Address record = anchor.add(position++ * 8);
        long offset = entry.byteOffsetFromUntaggedPool();
        Address target = bases.get(entry.poolRef).add(offset);
        map.add(record, target.toString());
        map.add(target, record.toString());
        DartObjectGraph.link(program, target, record, RefType.DATA);
        var info = ghidart.snapshot.DartPoolValues.describeSlotRecord(program, record);
        int digits = Math.max(4, String.valueOf(maxIndices.getOrDefault(entry.poolRef, 0)).length());
        String paddedIndex = String.format("%0" + digits + "d", entry.index);
        String suffix = info != null && info.slotTag() != null && !info.slotTag().isEmpty()
            ? "_" + info.slotTag() : "";
        String slotName = "slot_" + paddedIndex + "_pp_" + Long.toHexString(offset) + suffix;
        String description = info != null
            ? "PP+0x" + Long.toHexString(offset) + " [" + entry.index + "] " + info.summary()
            : program.getListing().getComment(CommentType.EOL, record);
        if (info != null) {
          String existingRecord = program.getListing().getComment(CommentType.EOL, record);
          if (existingRecord == null || existingRecord.startsWith("PP+0x")) {
            program.getListing().setComment(record, CommentType.EOL, description);
          }
        }
        slot(program, target, owners.get(entry.poolRef), slotName,
            description == null ? entry.kind.toString() : description, SourceType.ANALYSIS);
        if (info != null && info.stable() && info.fileTarget() != null) {
          operandDataReference(program, target, info.fileTarget());
        }
        monitor.increment();
      }
      pruneExport(program);
    } catch (IOException | CancelledException e) {
      throw e;
    } catch (Exception e) {
      throw new IOException("Cannot publish named pool views", e);
    } finally {
      program.setEventsEnabled(events);
    }
  }

  /** Clear analysis-owned instruction READ/WRITE references targeting DartSlots_PP.
   * Called ONLY by {@link DartPoolReferences#publish} right before rebuilding all
   * proved L2 PP accesses, never by {@link #publishPools} slot-view refreshes.
   * User-defined and imported references always survive.
   */
  public static void clearAnalysisPoolAccesses(Program program, TaskMonitor monitor)
      throws CancelledException {
    var block = program.getMemory().getBlock("DartSlots_PP");
    if (block == null) return;
    var range = new ghidra.program.model.address.AddressSet(block.getStart(), block.getEnd());
    var refs = program.getReferenceManager();
    var targets = refs.getReferenceDestinationIterator(range, true);
    while (targets.hasNext()) {
      monitor.checkCancelled();
      for (var ref : refs.getReferencesTo(targets.next())) {
        if (ref.getSource() == SourceType.ANALYSIS
            && (ref.getReferenceType().isRead() || ref.getReferenceType().isWrite())) {
          refs.delete(ref);
        }
      }
    }
  }

  public static void pruneExport(Program program) {
    var table = program.getSymbolTable();
    for (String rootName : new String[] {"Runtime", "Library"}) {
      var root = DartNamespaces.findNamespace(program, program.getGlobalNamespace(), rootName);
      var pp = DartNamespaces.findNamespace(program, root, "PP");
      var exported = DartNamespaces.findNamespace(program, pp, "Export");
      if (exported != null && exported.getSymbol().getSource() != SourceType.USER_DEFINED
          && !table.getSymbols(exported).hasNext()) exported.getSymbol().delete();
    }
  }

  /** Locate the unique memory operand on the instruction at {@code site} for a
   * PP or THR access so Ghidra Listing allows direct double-click navigation.
   * Falls back to {@code -1} (mnemonic) when ambiguous or no memory operand exists.
   */
  public static int memoryOperandIndex(Program program, Address site, String preferredBase) {
    var ins = program.getListing().getInstructionAt(site);
    if (ins == null) return -1;
    var base = preferredBase == null ? null : program.getRegister(preferredBase);
    int baseMatch = -1;
    int anyMem = -1;
    int memCount = 0;
    for (int i = 0; i < ins.getNumOperands(); i++) {
      int kind = ins.getOperandType(i);
      if (!ghidra.program.model.lang.OperandType.isDynamic(kind)
          && !ghidra.program.model.lang.OperandType.isIndirect(kind)) continue;
      memCount++;
      anyMem = i;
      if (base != null) {
        for (var obj : ins.getOpObjects(i)) {
          if (base.equals(obj)) {
            baseMatch = baseMatch == -1 ? i : -2;
            break;
          }
        }
      }
    }
    if (baseMatch >= 0) return baseMatch;
    return memCount == 1 ? anyMem : -1;
  }

  /** Link an instruction to a PP/THR slot model on its memory operand, migrating
   * any older analysis-owned mnemonic (-1) reference to the same slot cleanly.
   */
  public static boolean linkSlotReference(Program program, Address site, Address slotTarget,
      RefType type, String preferredBase) {
    var refs = program.getReferenceManager();
    int opIndex = memoryOperandIndex(program, site, preferredBase);
    if (refs.getReference(site, slotTarget, opIndex) != null) return false;
    if (opIndex != -1) {
      var legacy = refs.getReference(site, slotTarget, -1);
      if (legacy != null) {
        if (legacy.getSource() != SourceType.ANALYSIS) return false;
        refs.delete(legacy);
      }
    }
    refs.addMemoryReference(site, slotTarget, type, SourceType.ANALYSIS, opIndex);
    return true;
  }

  public static void access(Program program, Address site, Address record, RefType type) {
    Address model = forRecord(program, record);
    if (model != null) {
      linkSlotReference(program, site, model, type, "PP");
    }
  }
}
