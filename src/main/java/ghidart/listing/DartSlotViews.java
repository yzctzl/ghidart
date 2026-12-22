package ghidart.listing;

import ghidart.datatype.DartSlotDataType;
import ghidart.snapshot.DartClusterParser;
import ghidart.snapshot.DartObjectFacts;
import ghidart.snapshot.DartObjectGraph;
import ghidart.snapshot.DartPoolValues;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.data.Undefined;
import ghidra.program.model.lang.OperandType;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Namespace;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import java.io.IOException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;

/**
 * Named THR/PP offset models with native Listing anchors, labels, summaries, and XREFs.
 *
 * <p>Non-loaded overlays give each field a readable coordinate ({@code THR:offset} or
 * {@code PP:offset}). Bytes stay uninitialized: a snapshot reference ID is not a runtime
 * pointer or a constant value. Object semantics live in {@link DartPoolValues} /
 * {@link DartObjectFacts}; THR P-code proving and {@code /Dart/DartThread} typing live in
 * {@code DartThreadAnalyzer}.
 */
public final class DartSlotViews {
  private DartSlotViews() {}

  public static Address exportedStructure(Program program, String structure, long length,
      TaskMonitor monitor) throws IOException, CancelledException {
    if (!structure.equals("DartThread") && !structure.equals("DartObjectPool")) return null;
    return model(program, structure.equals("DartThread") ? "THR" : "PP", length, monitor);
  }

  /** Coordinate a proved two-level THR access without guessing Thread layout. */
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
        } else if (!primary.getParentNamespace().equals(owner)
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
        var range = new AddressSet(block.getStart(), block.getEnd());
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

  /** A bounded user-facing description, shared by model data and use sites. */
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
    var resolved = DartPoolValues.resolve(program, model);
    if (resolved != null) {
      return "PP+0x" + Long.toHexString(model.getOffset()) + " [pool " + resolved.poolRef()
          + ", slot " + resolved.index() + "] initial: " + resolved.summary();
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
    var lines = new LinkedHashSet<String>();
    String own = summary(program, address);
    if (!own.isEmpty()) lines.add(own);
    for (var ref : program.getReferenceManager().getReferencesFrom(address)) {
      if (!ref.getReferenceType().isRead() && !ref.getReferenceType().isWrite()) continue;
      String value = summary(program, ref.getToAddress());
      if (!value.isEmpty()) lines.add(value);
    }
    return List.copyOf(lines);
  }

  public static Address forRecord(Program program, Address record) {
    return DartObjectGraph.slotPeer(program, record);
  }

  public static void publishPools(Program program, String scopeName,
      DartClusterParser.Result objects, Address anchor, TaskMonitor monitor)
      throws IOException, CancelledException {
    Integer global = objects.roots.references().get("object_store.global_object_pool");
    var sizes = new HashMap<Integer, Long>();
    var maxIndices = new HashMap<Integer, Integer>();
    for (var entry : objects.imagePoolEntries()) {
      sizes.merge(entry.poolRef, entry.byteOffsetFromUntaggedPool() + 8, Math::max);
      maxIndices.merge(entry.poolRef, entry.index, Math::max);
    }
    var bases = new HashMap<Integer, Address>();
    var owners = new HashMap<Integer, Namespace>();
    boolean events = program.isSendingEvents();
    program.setEventsEnabled(false);
    try {
      if (sizes.isEmpty()) return;
      var pp = DartNamespaces.runtimeSlot(program, "PP", SourceType.ANALYSIS);
      var scope = DartNamespaces.namespace(program, pp, scopeName, false, SourceType.ANALYSIS);
      for (var pool : sizes.entrySet()) {
        String name = !scopeName.equals("vm") && pool.getKey().equals(global)
            ? "PP" : "PP_" + scopeName + "_" + pool.getKey();
        Address start = model(program, name, pool.getValue(), monitor);
        bases.put(pool.getKey(), start);
        owners.put(pool.getKey(),
            DartNamespaces.namespace(program, scope, "pool_" + pool.getKey(), false, SourceType.ANALYSIS));
      }
      var map = program.getUsrPropertyManager().getStringPropertyMap(DartObjectGraph.SLOT_RECORDS);
      if (map == null) map = program.getUsrPropertyManager().createStringPropertyMap(DartObjectGraph.SLOT_RECORDS);
      var objectFacts = DartObjectFacts.open(program);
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
        var info = objectFacts != null ? DartPoolValues.describeSlotRecord(objectFacts, record) : null;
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
   * Called ONLY by {@code DartPoolReferences.publish} right before rebuilding all
   * proved L2 PP accesses, never by {@link #publishPools} slot-view refreshes.
   */
  public static void clearAnalysisPoolAccesses(Program program, TaskMonitor monitor)
      throws CancelledException {
    var block = program.getMemory().getBlock("DartSlots_PP");
    if (block == null) return;
    var range = new AddressSet(block.getStart(), block.getEnd());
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

  /** Locate the unique memory operand on the instruction at {@code site} for a PP or THR access. */
  public static int memoryOperandIndex(Program program, Address site, String preferredBase) {
    var ins = program.getListing().getInstructionAt(site);
    if (ins == null) return -1;
    var base = preferredBase == null ? null : program.getRegister(preferredBase);
    int baseMatch = -1;
    int anyMem = -1;
    int memCount = 0;
    for (int i = 0; i < ins.getNumOperands(); i++) {
      int kind = ins.getOperandType(i);
      if (!OperandType.isDynamic(kind) && !OperandType.isIndirect(kind)) continue;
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

  /** Link an instruction to a PP slot model on its memory operand. */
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

  /** Link an instruction to a THR slot model at the mnemonic ({@code opIndex = -1}).
   * THR-using functions declare an ambient {@code DartThread * THR} local variable;
   * placing a memory reference on the {@code [THR + imm]} operand causes Ghidra's
   * {@code CodeUnitFormat} to render {@code [THR->field0_0x0 + Runtime::THR::...]}.
   * Migrates legacy {@code SourceType.ANALYSIS} operand references to {@code opIndex = -1}
   * while preserving user-defined or imported operand references.
   */
  public static boolean linkMnemonicSlotReference(Program program, Address site, Address slotTarget,
      RefType type) {
    var refs = program.getReferenceManager();
    boolean hasMnemonic = refs.getReference(site, slotTarget, -1) != null;
    boolean migrated = false;
    for (var existing : refs.getReferencesFrom(site)) {
      if (!existing.getToAddress().equals(slotTarget)) continue;
      if (existing.getOperandIndex() < 0) continue;
      if (existing.getSource() != SourceType.ANALYSIS) return false;
      refs.delete(existing);
      migrated = true;
    }
    if (hasMnemonic) return migrated;
    refs.addMemoryReference(site, slotTarget, type, SourceType.ANALYSIS, -1);
    return true;
  }

  public static void access(Program program, Address site, Address record, RefType type) {
    Address model = forRecord(program, record);
    if (model != null) {
      linkSlotReference(program, site, model, type, "PP");
    }
  }
}
