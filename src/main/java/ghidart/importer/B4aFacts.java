package ghidart.importer;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.CategoryPath;
import ghidra.program.model.data.Undefined;
import ghidra.program.model.listing.Program;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.util.StringPropertyMap;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** Reconcile retained b4a facts with native types, instructions and pool slots.
 * Both import orders use the same identity checks. No sidecar needs to be
 * opened when a later snapshot pass supplies the missing half of a match.
 */
public final class B4aFacts {
  private B4aFacts() {}

  static final String GENERATION = "b4aGeneration";
  public static final String FACTS = "ghidart.b4a";
  public static final String ANNOTATIONS = "ghidart.b4a.listing";
  public static final String POOL_FACTS = "ghidart.b4a.pool";
  public static final String CODE_FACTS = "ghidart.b4a.code";

  public static String exportedString(Program program, Address model, boolean stableOnly) {
    var facts = program.getUsrPropertyManager().getStringPropertyMap(POOL_FACTS);
    String raw = facts == null ? null : facts.getString(model);
    if (raw == null) return null;
    var slot = com.google.gson.JsonParser.parseString(raw).getAsJsonObject();
    if (!slot.has("string") || stableOnly && !slot.get("stable").getAsBoolean()) return null;
    return slot.get("string").getAsString();
  }

  public static boolean isImported(Program program) {
    return !program.getOptions("ghidart").getString(B4aFacts.GENERATION, "").isEmpty();
  }

  public static Address classKey(Program program, int cid) {
    return program.getAddressFactory().getAddressSpace("OTHER").getAddress(0x50_0000_0000L + cid);
  }

  /** Match Class identities by validated target CID, not by a pretty name or heap address. */
  public static void annotateClass(Program program, Address identity, int cid) {
    var facts = program.getUsrPropertyManager().getStringPropertyMap(FACTS);
    if (facts == null) return;
    String cls = facts.getString(classKey(program, cid));
    if (cls == null) return;
    String previous = facts.getString(identity);
    var record = previous == null ? new JsonObject() : JsonParser.parseString(previous).getAsJsonObject();
    var declaration = JsonParser.parseString(cls).getAsJsonObject();
    record.add("class", declaration);
    facts.add(identity, record.toString());
    enrichClassLayout(program, identity, cid, declaration);
  }

  /** Fill unnamed L2 slots from the validated b4a layout in either import order.
   * Keep the native Structure object so existing tagged pointers see the names.
   * Storage, retained L2 names and user edits are never replaced.
   */
  private static void enrichClassLayout(Program program, Address identity, int cid, JsonObject cls) {
    var facts = program.getUsrPropertyManager().getStringPropertyMap(ghidart.snapshot.DartObjectGraph.FACTS);
    String raw = facts == null ? null : facts.getString(identity);
    if (raw == null || !cls.has("size")) return;
    var object = JsonParser.parseString(raw).getAsJsonObject();
    if (!object.has("layout")) return;
    var layout = object.getAsJsonObject("layout");
    var manager = program.getDataTypeManager();
    var targetType = manager.getDataType(layout.get("typePath").getAsString());
    var sourceType = manager.getDataType(new CategoryPath("/Dart/B4a/Classes"),
        "Class_" + cid + "_" + ghidart.listing.DartNamespaces.clean(
            cls.has("name") && !cls.get("name").isJsonNull() ? cls.get("name").getAsString() : "unnamed"));
    if (!(targetType instanceof ghidra.program.model.data.Structure target)
        || !(sourceType instanceof ghidra.program.model.data.Structure source)
        || target.getLength() != cls.get("size").getAsInt()
        || source.getLength() != target.getLength()) return;
    int word = layout.get("word").getAsInt();
    var names = new java.util.HashSet<String>();
    for (var field : target.getDefinedComponents()) names.add(field.getFieldName());
    for (var field : source.getDefinedComponents()) {
      int offset = field.getOffset();
      var slot = target.getComponentAt(offset);
      if (offset < 8 || slot == null || slot.getOffset() != offset
          || slot.getLength() != word || field.getLength() != word
          || !("slot_" + Integer.toHexString(offset)).equals(slot.getFieldName())
          || field.getFieldName() == null || names.contains(field.getFieldName())) continue;
      String comment = slot.getComment();
      boolean tagged = "Tagged value".equals(comment)
          && slot.getDataType().getName().equals("DartTagged" + word * 8)
          && slot.getDataType().getCategoryPath().equals(target.getCategoryPath())
          && slot.getDataType() instanceof ghidra.program.model.data.TypeDef alias
          && alias.getDataType().isEquivalent(word == 4
              ? ghidra.program.model.data.DWordDataType.dataType
              : ghidra.program.model.data.QWordDataType.dataType);
      boolean unboxed = "Unboxed bits; numeric type is not implied".equals(comment)
          && Undefined.isUndefined(slot.getDataType());
      if (!tagged && !unboxed) continue;
      slot.setFieldName(field.getFieldName());
      slot.setComment(comment + "; b4a field name");
      names.add(field.getFieldName());
    }
  }

  /** Replay after L2 disassembles additional entries; keep retained export rows useful. */
  public static int restoreModelReferences(Program program, TaskMonitor monitor) throws CancelledException {
    var facts = program.getUsrPropertyManager().getStringPropertyMap(FACTS);
    if (facts == null) return 0;
    int linked = 0;
    monitor.setMessage("Linking exported THR/PP field accesses");
    var addresses = facts.getPropertyIterator();
    while (addresses.hasNext()) {
      monitor.checkCancelled();
      Address address = addresses.next();
      String stored = facts.getString(address);
      if (stored == null || !stored.contains("\"operands\"")) continue;
      var record = JsonParser.parseString(stored).getAsJsonObject();
      if (!record.has("operands")) continue;
      for (var value : record.getAsJsonArray("operands")) {
        linked += publishModelAccess(program, address, value.getAsJsonArray());
      }
    }
    return linked;
  }

  static int publishModelAccess(Program program, Address address, JsonArray row) {
    String structure = row.get(2).getAsString();
    if (!structure.equals("DartThread") && !structure.equals("DartObjectPool")) return 0;
    if (structure.equals("DartObjectPool")
        && program.getUsrPropertyManager().getStringPropertyMap(POOL_FACTS) != null) return 0;
    int operand = row.get(1).getAsInt();
    var instruction = program.getListing().getInstructionAt(address);
    if (instruction == null || operand >= instruction.getNumOperands()) return 0;
    Scalar scalar = null;
    int scalars = 0, registers = 0;
    boolean matchesBase = false;
    var base = program.getRegister(structure.equals("DartThread") ? "x26" : "x27");
    for (Object object : instruction.getOpObjects(operand)) {
      if (object instanceof Scalar value) { scalar = value; scalars++; }
      if (object instanceof ghidra.program.model.lang.Register register) {
        registers++;
        matchesBase |= register.equals(base);
      }
    }
    if (scalars > 1 || registers != 1 || !matchesBase) return 0;
    long offset = (scalar == null ? 0 : scalar.getSignedValue()) + row.get(3).getAsLong();
    // Unknown register-based addresses often have only a generic DATA operand
    // type in Ghidra. The decoded LOAD/STORE effects establish read/write kind.
    boolean read = false, write = false;
    for (var op : instruction.getPcode()) {
      read |= op.getOpcode() == ghidra.program.model.pcode.PcodeOp.LOAD;
      write |= op.getOpcode() == ghidra.program.model.pcode.PcodeOp.STORE;
    }
    if (!read && !write) return 0;
    var type = read && write ? RefType.READ_WRITE : read ? RefType.READ : RefType.WRITE;
    String modelName = structure.equals("DartThread") ? "THR" : "PP";
    var block = program.getMemory().getBlock("DartSlots_" + modelName);
    if (block == null || offset < 0 || offset >= block.getSize()) return 0;
    Address target = block.getStart().add(offset);
    if (program.getListing().getDataAt(target) == null) return 0;
    if (structure.equals("DartObjectPool")
        && program.getUsrPropertyManager().getStringPropertyMap(ghidart.snapshot.DartObjectGraph.FACTS) != null) {
      // Once L2 is available, require its pool provenance. Offset equality alone
      // cannot select the active pool when a function changes PP.
      boolean proved = ghidart.snapshot.DartObjectGraph.from(program, address).stream()
          .anyMatch(edge -> (edge.getReferenceType().isRead() || edge.getReferenceType().isWrite())
              && target.equals(ghidart.snapshot.DartObjectGraph.slotPeer(program, edge.getToAddress())));
      if (!proved) return 0;
    }
    if (program.getReferenceManager().getReference(address, target, -1) != null) return 0;
    program.getReferenceManager().addMemoryReference(address, target, type, SourceType.ANALYSIS, -1);
    return 1;
  }

  /** Attach L3 evidence to an L2-proved, pool-scoped slot. Never invent a pointer.
   * Called by L2 after its native reference is established, and by a later L3 import.
   */
  public static void annotatePoolSlot(Program program, Address site, Address slot, long offset) {
    var facts = program.getUsrPropertyManager().getStringPropertyMap(FACTS);
    if (facts == null) return;
    String json = facts.getString(site);
    if (json == null) return;
    var record = JsonParser.parseString(json).getAsJsonObject();
    if (!record.has("poolDescriptions")) return;
    var descriptions = new JsonArray();
    String previous = facts.getString(slot);
    var result = previous == null ? new JsonObject() : JsonParser.parseString(previous).getAsJsonObject();
    if (result.has("poolDescriptions")) descriptions = result.getAsJsonArray("poolDescriptions");
    for (var value : record.getAsJsonArray("poolDescriptions")) {
      var row = value.getAsJsonArray();
      if (row.get(0).getAsLong() != offset) continue;
      if (!descriptions.contains(row.get(1))) descriptions.add(row.get(1));
      appendAnnotation(program.getUsrPropertyManager().getStringPropertyMap(ANNOTATIONS),
          slot, "b4a: " + slotText(row.get(1).getAsJsonArray()));
    }
    if (descriptions.isEmpty()) return;
    result.add("poolDescriptions", descriptions);
    facts.add(slot, result.toString());
  }

  static String slotText(JsonArray row) {
    String description = row.get(2).getAsString();
    return description.isBlank() ? row.get(1).getAsString() : description;
  }

  static boolean appendAnnotation(StringPropertyMap map, Address address, String text) {
    if (map == null) return false;
    String previous = map.getString(address);
    if (previous != null && (previous.contains(text) || previous.length() > 8000)) return false;
    map.add(address, previous == null ? text : previous + "\n" + text);
    return true;
  }
}
