package ghidart.snapshot;

import com.google.gson.Gson;
import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.DataTypeComponent;
import ghidra.program.model.data.Structure;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.util.StringPropertyMap;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Single read-only semantic resolver for Dart ObjectPool slots.
 *
 * <p>Consumes only already-persisted {@link DartObjectGraph} facts, names, edges
 * and file-backed Listing data. No hardcoded SDK CIDs are used: structural CIDs
 * come from persisted {@link DartClassId.Table} metadata when available, with
 * O(1) structural fallback on pre-existing databases.
 */
public final class DartPoolValues {
  private static final Gson JSON = new Gson();
  private static final int MAX_TYPE_DEPTH = 3;
  private static final int MAX_TYPE_ARGS = 4;
  private static final int MAX_TOKEN_LEN = 72;

  private DartPoolValues() {}

  public enum Kind {
    STRING,
    IMMEDIATE,
    CODE,
    FUNCTION,
    CLOSURE,
    FIELD,
    CLASS,
    TYPE_ARGS,
    TYPE,
    FUNCTION_TYPE,
    TYPE_PARAM,
    RECORD_TYPE,
    MINT,
    DOUBLE,
    SMI,
    IMMUTABLE_LIST,
    ARRAY,
    CONST_MAP,
    CONST_SET,
    TYPED_DATA,
    TYPED_DATA_VIEW,
    RECORD,
    LIBRARY_PREFIX,
    SYMBOL,
    CONST_INSTANCE,
    BASE_OBJECT,
    UNLINKED_CALL,
    SUBTYPE_TEST_CACHE,
    EMPTY,
    NATIVE,
    UNKNOWN
  }

  /** Linked Dart Class identity and optional L2 Data Type layout path. */
  public record ClassRef(Address classRecord, String qualifiedName, String typePath) {
    public String shortName() {
      if (qualifiedName == null || qualifiedName.isEmpty()) {
        if (typePath == null) return "Class";
        int slash = typePath.lastIndexOf('/');
        return slash >= 0 ? typePath.substring(slash + 1) : typePath;
      }
      return stripPrivateKeys(shortDartName(qualifiedName, 1));
    }
  }

  /** Decoded field slot of a serialized Dart Instance (e.g. const object or enum). */
  public record FieldValue(int offset, String fieldName, String valueSummary, Address refTarget) {}

  /** Complete resolved semantics for one PP slot. */
  public record SlotInfo(
      Address record,
      Address model,
      int poolRef,
      int index,
      long ppOffset,
      String entryKind,
      boolean stable,
      boolean patchable,
      long immediate,
      int targetRef,
      Address targetRecord,
      Address fileTarget,
      Kind kind,
      String summary,
      String decompilerToken,
      String stringLiteral,
      String stringProblem,
      String slotTag,
      String valueSourceKind,
      List<ClassRef> classes) {

    public ClassRef primaryClass() {
      return classes == null || classes.isEmpty() ? null : classes.getFirst();
    }

    public List<ClassRef> classesWithLayout() {
      if (classes == null || classes.isEmpty()) return List.of();
      return classes.stream().filter(c -> c.typePath() != null).toList();
    }

    public List<ClassRef> classesWithNamespace() {
      if (classes == null || classes.isEmpty()) return List.of();
      return classes.stream()
          .filter(c -> c.qualifiedName() != null && !c.qualifiedName().isBlank())
          .toList();
    }

    public boolean isLiftableString() {
      return stable && kind == Kind.STRING && stringLiteral != null;
    }

    public boolean isLiftableImmediate() {
      return stable && kind == Kind.IMMEDIATE;
    }

    public boolean isLiftableToken() {
      return stable && decompilerToken != null && !decompilerToken.isEmpty()
          && kind != Kind.STRING && kind != Kind.IMMEDIATE && kind != Kind.EMPTY
          && kind != Kind.NATIVE && kind != Kind.UNKNOWN;
    }
  }

  /** Compact persisted structural CID map so version tables never need hardcoding. */
  static Map<String, Integer> cidMap(DartClassId.Table cids) {
    var map = new LinkedHashMap<String, Integer>();
    map.put("typeArguments", cids.typeArguments);
    map.put("type", cids.type);
    map.put("functionType", cids.functionType);
    map.put("recordType", cids.recordType);
    map.put("typeParameter", cids.typeParameter);
    map.put("closure", cids.closure);
    map.put("mint", cids.mint);
    map.put("double", cids.doubleCid);
    map.put("immutableArray", cids.immutableArray);
    map.put("array", cids.array);
    map.put("constMap", cids.constMap);
    map.put("constSet", cids.constSet);
    map.put("subtypeTestCache", cids.subtypeTestCache);
    map.put("unlinkedCall", cids.unlinkedCall);
    map.put("string", cids.string);
    map.put("oneByteString", cids.oneByteString);
    map.put("twoByteString", cids.twoByteString);
    map.put("field", cids.field);
    map.put("function", cids.function);
    map.put("code", cids.code);
    map.put("clazz", cids.clazz);
    map.put("instance", cids.instance);
    map.put("libraryPrefix", cids.libraryPrefix);
    map.put("record", cids.record);
    map.put("typedData", cids.typedData);
    map.put("externalTypedData", cids.externalTypedData);
    map.put("typedDataView", cids.typedDataView);
    map.put("typedDataInt8ArrayCid", cids.typedDataInt8ArrayCid);
    map.put("byteDataViewCid", cids.byteDataViewCid);
    map.put("typedDataCidStride", cids.typedDataCidStride);
    return map;
  }

  /** Resolve a PP slot from a PP overlay address, a DartObjects_* slot record, or an instruction site. */
  public static SlotInfo resolve(Program program, Address address) {
    if (program == null || address == null) return null;
    var facts = program.getUsrPropertyManager().getStringPropertyMap(DartObjectGraph.FACTS);
    if (facts == null) return null;
    Address record = locateSlotRecord(program, facts, address);
    if (record == null) return null;
    return describeSlotRecord(program, facts, record);
  }

  /** Resolve a PP slot directly when the DartObjects_* slot record is already known. */
  public static SlotInfo describeSlotRecord(Program program, Address record) {
    if (program == null || record == null) return null;
    var facts = program.getUsrPropertyManager().getStringPropertyMap(DartObjectGraph.FACTS);
    return facts == null ? null : describeSlotRecord(program, facts, record);
  }

  private static Address locateSlotRecord(Program program, StringPropertyMap facts, Address address) {
    Address peer = DartObjectGraph.slotPeer(program, address);
    if (peer != null && hasPoolRef(facts, peer)) return peer;
    if (hasPoolRef(facts, address)) return address;
    Address found = null;
    for (var edge : DartObjectGraph.from(program, address)) {
      if (edge.getReferenceType() != RefType.READ) continue;
      if (!hasPoolRef(facts, edge.getToAddress())) continue;
      if (found != null && !found.equals(edge.getToAddress())) return null;
      found = edge.getToAddress();
    }
    return found;
  }

  private static boolean hasPoolRef(StringPropertyMap facts, Address address) {
    String raw = facts.getString(address);
    return raw != null && raw.contains("\"poolRef\"");
  }

  private static SlotInfo describeSlotRecord(Program program, StringPropertyMap facts, Address record) {
    String raw = facts.getString(record);
    if (raw == null) return null;
    JsonObject slot;
    try {
      slot = JsonParser.parseString(raw).getAsJsonObject();
    } catch (RuntimeException e) {
      return null;
    }
    if (!slot.has("poolRef") || !slot.has("index") || !slot.has("kind")) return null;

    int poolRef = slot.get("poolRef").getAsInt();
    int index = slot.get("index").getAsInt();
    long ppOffset = DartClusterParser.PoolEntry.byteOffsetFromUntaggedPool(index);
    String entryKind = slot.get("kind").getAsString();
    int bits = slot.has("bits") ? slot.get("bits").getAsInt() : 0;
    int stableBits = slot.has("stableTaggedBits") ? slot.get("stableTaggedBits").getAsInt() : -1;
    long imm = slot.has("imm") ? slot.get("imm").getAsLong() : 0L;
    int refId = slot.has("refId") ? slot.get("refId").getAsInt() : 0;
    Address model = DartObjectGraph.slotPeer(program, record);

    boolean patchable = isPatchable(entryKind, bits, stableBits);
    boolean stable = switch (entryKind) {
      case "TAGGED" -> DartObjectGraph.stableTagged(slot);
      case "IMMEDIATE" -> !patchable;
      default -> false;
    };

    if ("EMPTY".equals(entryKind)) {
      return new SlotInfo(record, model, poolRef, index, ppOffset, entryKind, false, true, 0L, 0,
          null, null, Kind.EMPTY, "EMPTY (runtime-filled)", null, null, null, "Empty", "empty", List.of());
    }
    if ("NATIVE".equals(entryKind)) {
      return new SlotInfo(record, model, poolRef, index, ppOffset, entryKind, false, true, 0L, 0,
          null, null, Kind.NATIVE, "NATIVE (runtime entry)", null, null, null, "Native", "native", List.of());
    }
    if ("IMMEDIATE".equals(entryKind)) {
      String hex = "0x" + Long.toHexString(imm);
      String doubleHint = formatImmediateDoubleHint(imm);
      String summary = hex + (doubleHint != null ? " (double " + doubleHint + ")" : "")
          + (patchable ? " (patchable)" : "");
      return new SlotInfo(record, model, poolRef, index, ppOffset, entryKind, stable, patchable,
          imm, 0, null, null, Kind.IMMEDIATE, summary, null, null, null, "Imm", "immediate", List.of());
    }
    if (!"TAGGED".equals(entryKind)) {
      return new SlotInfo(record, model, poolRef, index, ppOffset, entryKind, false, true, 0L, refId,
          null, null, Kind.UNKNOWN, entryKind + " bits=0x" + Integer.toHexString(bits),
          null, null, null, "Slot", "unknown", List.of());
    }

    var cids = loadCids(program, record);
    var names = program.getUsrPropertyManager().getStringPropertyMap("ghidart.objects.names");
    Address targetRecord = null;
    Address directFileData = null;
    for (var edge : DartObjectGraph.from(program, record)) {
      if (edge.getReferenceType() != RefType.DATA) continue;
      Address to = edge.getToAddress();
      if (DartObjectGraph.isIdentity(program, to)) {
        if (targetRecord == null) targetRecord = to;
      } else {
        var data = program.getListing().getDefinedDataAt(to);
        if (data != null && data.hasStringValue() && directFileData == null) {
          directFileData = to;
        }
      }
    }

    // 1. Direct file-backed String payload linked to the pool slot
    if (directFileData != null) {
      String text = readFileString(program, directFileData);
      if (text != null) {
        return buildStringInfo(record, model, poolRef, index, ppOffset, entryKind, stable, patchable,
            refId, targetRecord, directFileData, text);
      }
    }

    if (targetRecord == null) {
      String summary = "TAGGED bits=0x" + Integer.toHexString(bits) + " ref #" + refId
          + (patchable ? " (patchable)" : "");
      return new SlotInfo(record, model, poolRef, index, ppOffset, entryKind, false, patchable,
          0L, refId, null, null, Kind.UNKNOWN, summary, null, null, null, "Obj", "unknown", List.of());
    }

    // 2. Inspect target object record in DartObjects_*
    return describeTaggedTarget(program, facts, names, cids, record, model, poolRef, index, ppOffset,
        entryKind, stable, patchable, bits, refId, targetRecord);
  }

  private static SlotInfo describeTaggedTarget(Program program, StringPropertyMap facts,
      StringPropertyMap names, Map<String, Integer> cids, Address slotRecord, Address model,
      int poolRef, int index, long ppOffset, String entryKind, boolean stable, boolean patchable,
      int bits, int refId, Address target) {

    String raw = facts.getString(target);
    JsonObject obj = parseObject(raw);
    String objName = names == null ? null : names.getString(target);
    // Isolate base references (1..numBaseObjects) inherit their facts/names from DartObjects_vm.
    if (obj == null && objName == null) {
      Address inherited = followInherited(program, target);
      if (inherited != null) {
        target = inherited;
        raw = facts.getString(target);
        obj = parseObject(raw);
        objName = names == null ? null : names.getString(target);
        cids = loadCids(program, target);
      }
    }
    int cid = serializedCid(obj);
    String patchSuffix = patchable ? " (patchable)" : "";

    // 2a. BaseObjects::* (null, true, false, empty_array, etc.)
    if (objName != null && objName.startsWith("BaseObjects::")) {
      String baseShort = objName.substring("BaseObjects::".length());
      String summary = patchable && "null".equals(baseShort)
          ? "null (patchable; runtime cache)"
          : objName + patchSuffix;
      String token = stable ? "Dart::" + sanitizeId(baseShort) : null;
      String tag = "null".equals(baseShort) ? (patchable ? "Cache" : "Null") : "Base";
      return new SlotInfo(slotRecord, model, poolRef, index, ppOffset, entryKind, stable, patchable,
          0L, refId, target, null, Kind.BASE_OBJECT, summary, token, null, null, tag, "base", List.of());
    }

    // 2b. String record (file-backed, empty "", or inherited)
    if (obj != null && ("String".equals(str(obj, "kind")) || obj.has("inheritedString"))) {
      Address payload = null;
      String text = null;
      if (obj.has("payload")) {
        payload = program.getAddressFactory().getAddress(str(obj, "payload"));
        if (payload != null) text = readFileString(program, payload);
      }
      if (text == null && obj.has("length") && obj.get("length").isJsonPrimitive()
          && obj.get("length").getAsInt() == 0) {
        text = "";
      }
      if (text == null && obj.has("inheritedString") && obj.get("inheritedString").isJsonObject()) {
        text = str(obj.getAsJsonObject("inheritedString"), "value");
      }
      if (text != null) {
        return buildStringInfo(slotRecord, model, poolRef, index, ppOffset, entryKind, stable,
            patchable, refId, target, payload, text);
      }
    }

    // 2c. Code object
    if ((obj != null && "Code".equals(str(obj, "kind")))
        || (objName != null && objName.startsWith("Code "))) {
      Address fnAddr = resolveCodeFunction(program, target);
      String full = objName != null && objName.startsWith("Code ")
          ? objName.substring(5) : (fnAddr != null ? symbolName(program, fnAddr) : "code_" + refId);
      String shortName = shortDartName(full, 2);
      String summary = "Code " + full + patchSuffix;
      String token = stable ? boundToken("Code::" + stripPrivateKeys(shortName), ppOffset) : null;
      List<ClassRef> classes = singleClass(resolveOwnerClass(program, facts, names, target, obj, 0));
      return new SlotInfo(slotRecord, model, poolRef, index, ppOffset, entryKind, stable, patchable,
          0L, refId, target, fnAddr, Kind.CODE, summary, token, null, null, "Code", "code", classes);
    }

    // 2d. Field object
    if ((obj != null && "Field".equals(str(obj, "kind")))
        || (objName != null && objName.startsWith("Field "))) {
      String fieldFull = formatFieldName(program, facts, names, target, obj, objName);
      String shortField = stripPrivateKeys(fieldFull);
      String storageNote = formatFieldStorage(obj);
      String summary = "Field " + fieldFull + storageNote + patchSuffix;
      String token = stable ? boundToken("Field::" + shortField, ppOffset) : null;
      List<ClassRef> classes = singleClass(resolveOwnerClass(program, facts, names, target, obj, 0));
      return new SlotInfo(slotRecord, model, poolRef, index, ppOffset, entryKind, stable, patchable,
          0L, refId, target, null, Kind.FIELD, summary, token, null, null, "Field", "field", classes);
    }

    // 2e. Class object
    if ((obj != null && "Class".equals(str(obj, "kind")))
        || (objName != null && objName.startsWith("Class "))) {
      String clsFull = objName != null && objName.startsWith("Class ") ? objName.substring(6) : "class_" + refId;
      String shortCls = stripPrivateKeys(shortDartName(clsFull, 1));
      String summary = "Class " + clsFull + patchSuffix;
      String token = stable ? boundToken("Class<" + shortCls + ">", ppOffset) : null;
      List<ClassRef> classes = singleClass(buildClassRef(program, facts, names, target));
      return new SlotInfo(slotRecord, model, poolRef, index, ppOffset, entryKind, stable, patchable,
          0L, refId, target, null, Kind.CLASS, summary, token, null, null, "Class", "class", classes);
    }

    // 2f. UnlinkedCall (callSite)
    if (obj != null && obj.has("callSite") && obj.get("callSite").isJsonObject()) {
      var cs = obj.getAsJsonObject("callSite");
      String selector = str(cs, "selector");
      String summary = "UnlinkedCall " + (selector != null ? selector : "#" + refId) + patchSuffix;
      String token = stable ? boundToken("UnlinkedCall::" + sanitizeId(selector != null ? selector : "call"), ppOffset) : null;
      return new SlotInfo(slotRecord, model, poolRef, index, ppOffset, entryKind, stable, patchable,
          0L, refId, target, null, Kind.UNLINKED_CALL, summary, token, null, null, "Call", "call_site", List.of());
    }

    // 2g. Function object
    if ((obj != null && obj.has("functionInfo"))
        || (objName != null && objName.startsWith("Function "))) {
      Address fnAddr = resolveFunctionTarget(program, target);
      String fnFull = formatFunctionName(program, facts, names, target, obj, objName, fnAddr);
      String shortFn = stripPrivateKeys(shortDartName(fnFull, 2));
      String summary = "Function " + fnFull + patchSuffix;
      String token = stable ? boundToken("Func::" + shortFn, ppOffset) : null;
      List<ClassRef> classes = singleClass(resolveOwnerClass(program, facts, names, target, obj, 0));
      return new SlotInfo(slotRecord, model, poolRef, index, ppOffset, entryKind, stable, patchable,
          0L, refId, target, fnAddr, Kind.FUNCTION, summary, token, null, null, "Func", "function", classes);
    }

    // 2h. Type object
    if (obj != null && (obj.has("type") || obj.has("typeClassRef"))) {
      String typeText = formatType(program, facts, names, cids, target, obj, 0, new HashSet<>());
      String summary = "Type " + typeText + patchSuffix;
      String token = stable ? boundToken("Type<" + typeText + ">", ppOffset) : null;
      var collected = new LinkedHashMap<Address, ClassRef>();
      collectTypeClasses(program, facts, names, cids, target, obj, 0, new HashSet<>(), collected);
      return new SlotInfo(slotRecord, model, poolRef, index, ppOffset, entryKind, stable, patchable,
          0L, refId, target, null, Kind.TYPE, summary, token, null, null, "Type", "type",
          List.copyOf(collected.values()));
    }

    // 2i. FunctionType (signature)
    if (obj != null && obj.has("signature") && obj.get("signature").isJsonObject()) {
      var sig = obj.getAsJsonObject("signature");
      int fixed = sig.has("numFixed") ? sig.get("numFixed").getAsInt() : 0;
      int opt = sig.has("numOptional") ? sig.get("numOptional").getAsInt() : 0;
      String text = "Fn(" + fixed + (opt > 0 ? "+" + opt : "") + ")";
      String summary = "FunctionType " + text + patchSuffix;
      String token = stable ? boundToken("Type<" + text + ">", ppOffset) : null;
      return new SlotInfo(slotRecord, model, poolRef, index, ppOffset, entryKind, stable, patchable,
          0L, refId, target, null, Kind.FUNCTION_TYPE, summary, token, null, null, "FnType", "type", List.of());
    }

    // 2j. Mint (boxed integer — NEVER PRIMITIVE!)
    if (obj != null && obj.has("integer") && obj.get("integer").isJsonPrimitive()) {
      long v = obj.get("integer").getAsLong();
      String summary = "Mint " + v + " (0x" + Long.toHexString(v) + ")" + patchSuffix;
      String token = stable ? "Mint(" + v + ")" : null;
      return new SlotInfo(slotRecord, model, poolRef, index, ppOffset, entryKind, stable, patchable,
          0L, refId, target, null, Kind.MINT, summary, token, null, null, "Mint", "number", List.of());
    }

    // 2k. Double (boxed double — NEVER PRIMITIVE, NEVER inferred from EOL comments)
    if (matchesCid(cids, "double", cid) || (obj != null && obj.has("doubleBits"))) {
      String dbl = extractDoubleValue(obj);
      String summary = "Double " + dbl + patchSuffix;
      String token = stable ? "Double(" + dbl + ")" : null;
      return new SlotInfo(slotRecord, model, poolRef, index, ppOffset, entryKind, stable, patchable,
          0L, refId, target, null, Kind.DOUBLE, summary, token, null, null, "Double", "number", List.of());
    }

    // 2l. TypeArguments
    if (isTypeArguments(program, names, cids, target, obj, cid)) {
      String args = formatTypeArguments(program, facts, names, cids, target, obj, 0, new HashSet<>());
      String summary = "TypeArguments" + args + patchSuffix;
      String token = stable ? boundToken("TypeArgs" + args, ppOffset) : null;
      var collected = new LinkedHashMap<Address, ClassRef>();
      collectTypeArgumentClasses(program, facts, names, cids, target, obj, 0, new HashSet<>(), collected);
      return new SlotInfo(slotRecord, model, poolRef, index, ppOffset, entryKind, stable, patchable,
          0L, refId, target, null, Kind.TYPE_ARGS, summary, token, null, null, "TypeArgs", "type_args",
          List.copyOf(collected.values()));
    }

    // 2m. SubtypeTestCache
    if (isSubtypeTestCache(program, names, cids, target, obj, cid)) {
      String summary = "SubtypeTestCache" + (patchable ? " (patchable; runtime cache)" : "");
      String token = stable ? "SubtypeTestCache_pp_" + Long.toHexString(ppOffset) : null;
      return new SlotInfo(slotRecord, model, poolRef, index, ppOffset, entryKind, stable, patchable,
          0L, refId, target, null, Kind.SUBTYPE_TEST_CACHE, summary, token, null, null, "STC", "cache", List.of());
    }

    // 2n. Closure
    Address closureFnRecord = findClosureFunction(program, facts, names, cids, target, obj, cid);
    if (closureFnRecord != null || matchesCid(cids, "closure", cid)) {
      Address fnAddr = closureFnRecord == null ? null : resolveFunctionTarget(program, closureFnRecord);
      JsonObject fnObj = closureFnRecord == null ? null : parseObject(facts.getString(closureFnRecord));
      String fnName = closureFnRecord == null ? "closure_" + refId
          : formatFunctionName(program, facts, names, closureFnRecord, fnObj,
              names == null ? null : names.getString(closureFnRecord), fnAddr);
      String shortFn = stripPrivateKeys(shortDartName(fnName, 2));
      String summary = "Closure " + fnName + patchSuffix;
      String token = stable ? boundToken("Closure::" + shortFn, ppOffset) : null;
      List<ClassRef> classes = closureFnRecord == null ? List.of()
          : singleClass(resolveOwnerClass(program, facts, names, closureFnRecord, fnObj, 0));
      return new SlotInfo(slotRecord, model, poolRef, index, ppOffset, entryKind, stable, patchable,
          0L, refId, target, fnAddr, Kind.CLOSURE, summary, token, null, null, "Closure", "closure", classes);
    }

    // 2o. TypeParameter
    if (isTypeParameter(program, cids, obj, cid, facts, target)) {
      String summary = "TypeParameter" + patchSuffix;
      String token = stable ? "TypeParam_pp_" + Long.toHexString(ppOffset) : null;
      return new SlotInfo(slotRecord, model, poolRef, index, ppOffset, entryKind, stable, patchable,
          0L, refId, target, null, Kind.TYPE_PARAM, summary, token, null, null, "TypeParam", "type", List.of());
    }

    // 2p. RecordType
    if (matchesCid(cids, "recordType", cid)) {
      String summary = "RecordType" + patchSuffix;
      String token = stable ? "RecordType_pp_" + Long.toHexString(ppOffset) : null;
      return new SlotInfo(slotRecord, model, poolRef, index, ppOffset, entryKind, stable, patchable,
          0L, refId, target, null, Kind.RECORD_TYPE, summary, token, null, null, "RecType", "type", List.of());
    }

    // 2q. ConstMap / ConstSet
    if (isConstMap(program, facts, names, cids, target, obj, cid)) {
      int pairs = constMapPairCount(program, facts, target, obj);
      String typeArgs = constCollectionTypeArgs(program, facts, names, cids, target, obj);
      String summary = "ConstMap" + typeArgs + (pairs >= 0 ? "[" + pairs + "]" : "") + patchSuffix;
      String token = stable ? (pairs == 0
          ? boundToken("ConstMap" + typeArgs + "[0]", ppOffset)
          : "ConstMap" + (pairs > 0 ? "_" + pairs : "") + "_pp_" + Long.toHexString(ppOffset)) : null;
      List<ClassRef> classes = constCollectionClasses(program, facts, names, cids, target, obj);
      return new SlotInfo(slotRecord, model, poolRef, index, ppOffset, entryKind, stable, patchable,
          0L, refId, target, null, Kind.CONST_MAP, summary, token, null, null, "Map", "collection", classes);
    }
    if (matchesCid(cids, "constSet", cid)) {
      String typeArgs = constCollectionTypeArgs(program, facts, names, cids, target, obj);
      String summary = "ConstSet" + typeArgs + patchSuffix;
      String token = stable ? "ConstSet_pp_" + Long.toHexString(ppOffset) : null;
      List<ClassRef> classes = constCollectionClasses(program, facts, names, cids, target, obj);
      return new SlotInfo(slotRecord, model, poolRef, index, ppOffset, entryKind, stable, patchable,
          0L, refId, target, null, Kind.CONST_SET, summary, token, null, null, "Set", "collection", classes);
    }

    // 2r. ImmutableArray vs mutable Array (kImmutableArrayCid vs kArrayCid)
    if (isImmutableArray(cids, cid)) {
      int len = listLength(obj);
      String preview = previewListElements(program, facts, names, cids, target, obj, len);
      String summary = "ImmutableList[" + len + "]" + (preview.isEmpty() ? "" : " " + preview) + patchSuffix;
      String token = stable ? (len == 0 ? "ConstList[0]"
          : "ConstList[" + len + "]_pp_" + Long.toHexString(ppOffset)) : null;
      List<ClassRef> classes = constCollectionClasses(program, facts, names, cids, target, obj);
      return new SlotInfo(slotRecord, model, poolRef, index, ppOffset, entryKind, stable, patchable,
          0L, refId, target, null, Kind.IMMUTABLE_LIST, summary, token, null, null, "List", "collection", classes);
    }
    if (isMutableArray(program, facts, names, cids, target, obj, cid)) {
      int len = listLength(obj);
      String preview = previewListElements(program, facts, names, cids, target, obj, len);
      String summary = "Array[" + len + "]" + (preview.isEmpty() ? "" : " " + preview) + patchSuffix;
      String token = stable ? "Array[" + len + "]_pp_" + Long.toHexString(ppOffset) : null;
      List<ClassRef> classes = constCollectionClasses(program, facts, names, cids, target, obj);
      return new SlotInfo(slotRecord, model, poolRef, index, ppOffset, entryKind, stable, patchable,
          0L, refId, target, null, Kind.ARRAY, summary, token, null, null, "Array", "collection", classes);
    }

    // 2r-bis. TypedDataView (does NOT own inline snapshot bytes) vs owned TypedData
    if (isTypedDataView(cids, cid)) {
      var scalars = serializedScalars(obj);
      long len = scalars != null && !scalars.isEmpty() ? scalars.get(0).getAsLong() : -1;
      String summary = "TypedDataView" + (len >= 0 ? "[" + len + "]" : "") + patchSuffix;
      String token = stable ? "TypedDataView_pp_" + Long.toHexString(ppOffset) : null;
      return new SlotInfo(slotRecord, model, poolRef, index, ppOffset, entryKind, stable, patchable,
          0L, refId, target, null, Kind.TYPED_DATA_VIEW, summary, token, null, null, "BytesView", "typed_data", List.of());
    }
    if (isTypedData(cids, obj, cid)) {
      var scalars = serializedScalars(obj);
      long len = scalars != null && !scalars.isEmpty() ? scalars.get(0).getAsLong() : -1;
      long elemSize = scalars != null && scalars.size() > 1 ? scalars.get(1).getAsLong() : -1;
      Address dataTarget = findFileDataEdge(program, target);
      String dims = len >= 0 && elemSize > 0 ? "[" + len + " x " + elemSize + "B]"
          : (len >= 0 ? "[" + len + "]" : "");
      String summary = "TypedData" + dims + patchSuffix;
      String token = stable ? "TypedData" + (len >= 0 && elemSize > 0 ? "_" + len + "x" + elemSize + "B" : "")
          + "_pp_" + Long.toHexString(ppOffset) : null;
      return new SlotInfo(slotRecord, model, poolRef, index, ppOffset, entryKind, stable, patchable,
          0L, refId, target, dataTarget, Kind.TYPED_DATA, summary, token, null, null, "Bytes", "typed_data", List.of());
    }

    // 2r-ter. Dart 3 Record constant (e.g. const (a, b))
    if (isRecord(cids, obj, cid)) {
      var refs = serializedRefs(obj);
      int count = refs == null ? 0 : refs.size();
      String preview = previewRecordFields(program, facts, names, cids, target, refs);
      String summary = "Record" + (preview.isEmpty() ? "[" + count + "]" : preview) + patchSuffix;
      String token = stable ? "ConstRecord_" + count + "_pp_" + Long.toHexString(ppOffset) : null;
      return new SlotInfo(slotRecord, model, poolRef, index, ppOffset, entryKind, stable, patchable,
          0L, refId, target, null, Kind.RECORD, summary, token, null, null, "Record", "record", List.of());
    }

    // 2r-quater. LibraryPrefix (deferred import prefix)
    if (isLibraryPrefix(cids, obj, cid)) {
      String prefixName = null;
      if (obj != null && obj.has("declaration") && obj.get("declaration").isJsonObject()) {
        var decl = obj.getAsJsonObject("declaration");
        if (decl.has("nameRefId")) {
          prefixName = resolveRefString(program, facts, target, decl.get("nameRefId").getAsInt());
        }
      }
      String summary = "LibraryPrefix " + (prefixName != null ? previewString(prefixName, 40) : "#" + refId) + patchSuffix;
      String token = stable ? boundToken("LibraryPrefix::" + sanitizeId(prefixName != null ? prefixName : "prefix_" + refId), ppOffset) : null;
      return new SlotInfo(slotRecord, model, poolRef, index, ppOffset, entryKind, stable, patchable,
          0L, refId, target, null, Kind.LIBRARY_PREFIX, summary, token, null, null, "Prefix", "library_prefix", List.of());
    }

    // 2s. Immutable / user Instance (including Symbol, Enum, and const Object)
    Address classRec = findInstanceClass(program, facts, names, target);
    if (classRec != null || (obj != null && obj.has("instanceSlots"))
        || matchesCid(cids, "instance", cid)) {
      return describeInstance(program, facts, names, slotRecord, model, poolRef, index, ppOffset,
          entryKind, stable, patchable, refId, target, obj, classRec, matchesCid(cids, "instance", cid));
    }

    // Generic fallback (never infer semantics from Listing EOL comments)
    String fallback = (objName != null ? objName : "TAGGED bits=0x" + Integer.toHexString(bits)
        + " ref #" + refId + (cid >= 0 ? " (cid=" + cid + ")" : "")) + patchSuffix;
    return new SlotInfo(slotRecord, model, poolRef, index, ppOffset, entryKind, false, patchable,
        0L, refId, target, null, Kind.UNKNOWN, fallback, null, null, null, "Obj", "unknown", List.of());
  }

  private static SlotInfo buildStringInfo(Address slotRecord, Address model, int poolRef, int index,
      long ppOffset, String entryKind, boolean stable, boolean patchable, int refId,
      Address targetRecord, Address filePayload, String text) {
    String problem = stringLiteralProblem(text);
    boolean fileBacked = isFileBackedString(filePayload, slotRecord, targetRecord);
    String liftable = (stable && problem == null && (fileBacked || text.isEmpty())) ? text : null;
    String preview = previewString(text, 80);
    String summary = "String " + preview + (patchable ? " (patchable)" : "");
    Address fileTarget = text.isEmpty() ? null : filePayload;
    return new SlotInfo(slotRecord, model, poolRef, index, ppOffset, entryKind, stable, patchable,
        0L, refId, targetRecord, fileTarget, Kind.STRING, summary, null, liftable, problem,
        "String", "string", List.of());
  }

  private static boolean isFileBackedString(Address payload, Address slotRecord, Address targetRecord) {
    return payload != null;
  }

  /** Native CPOOL prints NUL-terminated UTF-8; reject embedded NUL or unpaired surrogates. */
  public static String stringLiteralProblem(String text) {
    if (text == null) return "String value unavailable.";
    if (text.indexOf(0) >= 0) {
      return "Embedded NUL: kept as explicit-length data; native String literals would truncate it.";
    }
    if (!StandardCharsets.UTF_8.newEncoder().canEncode(text)) {
      return "Unpaired UTF-16 units: kept as raw character data to preserve the exact value.";
    }
    return null;
  }

  private static SlotInfo describeInstance(Program program, StringPropertyMap facts,
      StringPropertyMap names, Address slotRecord, Address model, int poolRef, int index,
      long ppOffset, String entryKind, boolean stable, boolean patchable, int refId,
      Address target, JsonObject obj, Address classRec, boolean isBaseObjectInstance) {
    String patchSuffix = patchable ? " (patchable)" : "";
    String fullClass = classRec != null && names != null ? names.getString(classRec) : null;
    if (fullClass != null && fullClass.startsWith("Class ")) fullClass = fullClass.substring(6);
    if (fullClass == null && isBaseObjectInstance) fullClass = "SDK::core::Object";
    String shortClass = fullClass == null ? "Instance" : stripPrivateKeys(shortDartName(fullClass, 1));
    boolean immutable = isBaseObjectInstance
        || (obj != null && obj.has("immutable") && obj.get("immutable").getAsBoolean());
    String prefix = immutable ? "const " : "";

    // Special case 1: SDK::_internal::Symbol -> Symbol("foo")
    List<ClassRef> classes = singleClass(buildClassRef(program, facts, names, classRec));
    if (fullClass != null && (fullClass.equals("SDK::_internal::Symbol")
        || fullClass.endsWith("::Symbol"))) {
      String symText = firstSlotString(program, facts, target, obj);
      if (symText != null) {
        String preview = previewString(symText, 48);
        String summary = "Symbol(" + preview + ")" + patchSuffix;
        String token = stable ? formatSymbolToken(symText, ppOffset) : null;
        return new SlotInfo(slotRecord, model, poolRef, index, ppOffset, entryKind, stable, patchable,
            0L, refId, target, null, Kind.SYMBOL, summary, token, null, null, "Symbol", "symbol", classes);
      }
    }

    // Special case 2: Dart Enum (has String field named "_name" in L2 class layout)
    String enumName = findEnumName(program, facts, classRec, target, obj);
    if (enumName != null && !enumName.isEmpty()) {
      String summary = prefix + shortClass + "." + enumName + patchSuffix;
      String token = stable ? boundToken("const_" + sanitizeId(shortClass) + "_" + sanitizeId(enumName), ppOffset) : null;
      return new SlotInfo(slotRecord, model, poolRef, index, ppOffset, entryKind, stable, patchable,
          0L, refId, target, null, Kind.CONST_INSTANCE, summary, token, null, null, "Const", "const", classes);
    }

    // Special case 3: Empty const singleton like `const Object()`
    int slotCount = (obj != null && obj.has("instanceSlots") && obj.get("instanceSlots").isJsonArray())
        ? obj.getAsJsonArray("instanceSlots").size() : 0;
    String summary = prefix + (fullClass != null ? shortClass : "Instance")
        + (slotCount > 0 ? " {" + slotCount + " fields}" : "") + patchSuffix;
    String token = null;
    if (stable) {
      String base = "const_" + sanitizeId(shortClass);
      token = (slotCount == 0 && "Object".equals(shortClass))
          ? base : boundToken(base + "_pp_" + Long.toHexString(ppOffset), ppOffset);
    }
    return new SlotInfo(slotRecord, model, poolRef, index, ppOffset, entryKind, stable, patchable,
        0L, refId, target, null, Kind.CONST_INSTANCE, summary, token, null, null, "Const", "const", classes);
  }

  private static String formatSymbolToken(String symText, long ppOffset) {
    if (symText.length() <= 40 && isPrintableSymbol(symText)) {
      return "Symbol(\"" + symText + "\")";
    }
    return "Symbol_pp_" + Long.toHexString(ppOffset);
  }

  private static boolean isPrintableSymbol(String text) {
    for (int i = 0; i < text.length(); i++) {
      char c = text.charAt(i);
      if (c < 0x20 || c > 0x7e || c == '"' || c == '\\') return false;
    }
    return true;
  }

  private static String firstSlotString(Program program, StringPropertyMap facts, Address target,
      JsonObject obj) {
    if (obj == null || !obj.has("instanceSlots") || !obj.get("instanceSlots").isJsonArray()) return null;
    for (var elem : obj.getAsJsonArray("instanceSlots")) {
      if (!elem.isJsonObject()) continue;
      var slot = elem.getAsJsonObject();
      int ref = slot.has("targetRef") ? slot.get("targetRef").getAsInt() : -1;
      if (ref <= 0) continue;
      String s = resolveRefString(program, facts, target, ref);
      if (s != null) return s;
    }
    return null;
  }

  private static String findEnumName(Program program, StringPropertyMap facts, Address classRec,
      Address target, JsonObject obj) {
    if (classRec == null || obj == null || !obj.has("instanceSlots")
        || !obj.get("instanceSlots").isJsonArray()) return null;
    JsonObject clsObj = parseObject(facts.getString(classRec));
    if (clsObj == null || !clsObj.has("layout") || !clsObj.get("layout").isJsonObject()) return null;
    String typePath = str(clsObj.getAsJsonObject("layout"), "typePath");
    if (typePath == null) return null;
    var dt = program.getDataTypeManager().getDataType(typePath);
    if (!(dt instanceof Structure struct)) return null;
    for (var elem : obj.getAsJsonArray("instanceSlots")) {
      if (!elem.isJsonObject()) continue;
      var slot = elem.getAsJsonObject();
      int ref = slot.has("targetRef") ? slot.get("targetRef").getAsInt() : -1;
      if (ref <= 0 || !slot.has("byteOffset")) continue;
      int offset = slot.get("byteOffset").getAsInt();
      var comp = struct.getComponentAt(offset);
      if (comp == null) continue;
      String fieldName = comp.getFieldName();
      if (isEnumNameField(fieldName, offset)) {
        return resolveRefString(program, facts, target, ref);
      }
    }
    return null;
  }

  private static boolean isEnumNameField(String fieldName, int offset) {
    if (fieldName == null) return false;
    String clean = stripOffsetSuffix(fieldName, offset);
    return "_name".equals(clean) || clean.startsWith("_name@");
  }

  private static String stripOffsetSuffix(String fieldName, int offset) {
    if (fieldName == null) return "";
    String suffix = "_" + Integer.toHexString(offset);
    if (fieldName.endsWith(suffix) && fieldName.length() > suffix.length()) {
      return fieldName.substring(0, fieldName.length() - suffix.length());
    }
    return fieldName;
  }

  /** Resolve the ClassRef associated with a serialized Instance (or PP slot targeting one). */
  public static ClassRef instanceClass(Program program, Address address) {
    if (program == null || address == null) return null;
    var facts = program.getUsrPropertyManager().getStringPropertyMap(DartObjectGraph.FACTS);
    if (facts == null) return null;
    var names = program.getUsrPropertyManager().getStringPropertyMap("ghidart.objects.names");
    Address target = unwrapInstanceTarget(program, facts, address);
    if (target == null) return null;
    Address classRec = findInstanceClass(program, facts, names, target);
    return classRec == null ? null : buildClassRef(program, facts, names, classRec);
  }

  /** Decode fields of a serialized Dart Instance (or a PP slot pointing to one)
   * using the class's published /Dart/L2/.../CID_* layout names.
   */
  public static List<FieldValue> decodedInstanceFields(Program program, Address address) {
    if (program == null || address == null) return List.of();
    var facts = program.getUsrPropertyManager().getStringPropertyMap(DartObjectGraph.FACTS);
    if (facts == null) return List.of();
    var names = program.getUsrPropertyManager().getStringPropertyMap("ghidart.objects.names");
    Address target = unwrapInstanceTarget(program, facts, address);
    if (target == null) return List.of();
    JsonObject obj = parseObject(facts.getString(target));
    if (obj == null || !obj.has("instanceSlots") || !obj.get("instanceSlots").isJsonArray()) {
      return List.of();
    }
    Address classRec = findInstanceClass(program, facts, names, target);
    Structure struct = null;
    if (classRec != null) {
      ClassRef cls = buildClassRef(program, facts, names, classRec);
      if (cls != null && cls.typePath() != null) {
        var dt = program.getDataTypeManager().getDataType(cls.typePath());
        if (dt instanceof Structure s) struct = s;
      }
    }
    var cids = loadCids(program, target);
    var result = new ArrayList<FieldValue>();
    for (var elem : obj.getAsJsonArray("instanceSlots")) {
      if (!elem.isJsonObject()) continue;
      var slot = elem.getAsJsonObject();
      if (!slot.has("byteOffset")) continue;
      int offset = slot.get("byteOffset").getAsInt();
      String fieldName = "slot_0x" + Integer.toHexString(offset);
      if (struct != null) {
        DataTypeComponent comp = struct.getComponentAt(offset);
        if (comp != null && comp.getFieldName() != null && !comp.getFieldName().isBlank()) {
          String rawName = comp.getFieldName();
          if (rawName.equals("slot_" + Integer.toHexString(offset))) {
            fieldName = "slot_0x" + Integer.toHexString(offset);
          } else {
            fieldName = stripPrivateKeys(stripOffsetSuffix(rawName, offset));
          }
        }
      }
      if (slot.has("unboxed") && !slot.get("unboxed").isJsonNull()) {
        long bits = slot.get("unboxed").getAsLong();
        String dbl = formatImmediateDoubleHint(bits);
        String val = bits + " (0x" + Long.toHexString(bits) + ")"
            + (dbl != null ? " [double " + dbl + "]" : "");
        result.add(new FieldValue(offset, fieldName, val, null));
      } else if (slot.has("targetRef") && slot.get("targetRef").getAsInt() > 0) {
        int ref = slot.get("targetRef").getAsInt();
        Address refAddr = refAddress(program, target, ref);
        String val = describeValueRef(program, facts, names, cids, refAddr, 0);
        result.add(new FieldValue(offset, fieldName, val, refAddr));
      } else {
        result.add(new FieldValue(offset, fieldName, "0", null));
      }
    }
    return List.copyOf(result);
  }

  private static Address unwrapInstanceTarget(Program program, StringPropertyMap facts, Address address) {
    Address candidate = address;
    SlotInfo slot = resolve(program, address);
    if (slot != null && slot.targetRecord() != null) {
      candidate = slot.targetRecord();
    }
    String raw = facts.getString(candidate);
    if (raw == null) {
      Address inherited = followInherited(program, candidate);
      if (inherited != null) candidate = inherited;
    }
    JsonObject obj = parseObject(facts.getString(candidate));
    return obj != null && obj.has("instanceSlots") ? candidate : null;
  }

  private static String describeValueRef(Program program, StringPropertyMap facts,
      StringPropertyMap names, Map<String, Integer> cids, Address addr, int depth) {
    if (addr == null) return "unresolved";
    String raw = facts.getString(addr);
    String objName = names == null ? null : names.getString(addr);
    if (raw == null && objName == null) {
      Address inherited = followInherited(program, addr);
      if (inherited != null) {
        addr = inherited;
        raw = facts.getString(addr);
        objName = names == null ? null : names.getString(addr);
        cids = loadCids(program, addr);
      }
    }
    if (objName != null && objName.startsWith("BaseObjects::")) {
      return objName.substring("BaseObjects::".length());
    }
    JsonObject obj = parseObject(raw);
    if (obj != null && ("String".equals(str(obj, "kind")) || obj.has("inheritedString"))) {
      String text = null;
      if (obj.has("payload")) {
        Address payload = program.getAddressFactory().getAddress(str(obj, "payload"));
        if (payload != null) text = readFileString(program, payload);
      }
      if (text == null && obj.has("length") && obj.get("length").isJsonPrimitive()
          && obj.get("length").getAsInt() == 0) {
        text = "";
      }
      if (text == null && obj.has("inheritedString") && obj.get("inheritedString").isJsonObject()) {
        text = str(obj.getAsJsonObject("inheritedString"), "value");
      }
      if (text != null) return previewString(text, 64);
    }
    if (obj != null && obj.has("integer") && obj.get("integer").isJsonPrimitive()) {
      long v = obj.get("integer").getAsLong();
      return v + " (0x" + Long.toHexString(v) + ")";
    }
    int cid = serializedCid(obj);
    if (matchesCid(cids, "double", cid) || (obj != null && obj.has("doubleBits"))) {
      return extractDoubleValue(obj);
    }
    if (obj != null && (obj.has("type") || obj.has("typeClassRef"))) {
      return "Type<" + formatType(program, facts, names, cids, addr, obj, 0, new HashSet<>()) + ">";
    }
    if (isTypeArguments(program, names, cids, addr, obj, cid)) {
      return "TypeArgs" + formatTypeArguments(program, facts, names, cids, addr, obj, 0, new HashSet<>());
    }
    if (isImmutableArray(cids, cid)) {
      int len = listLength(obj);
      String prev = previewListElements(program, facts, names, cids, addr, obj, len);
      return "ImmutableList[" + len + "]" + (prev.isEmpty() ? "" : " " + prev);
    }
    if (isMutableArray(program, facts, names, cids, addr, obj, cid)) {
      int len = listLength(obj);
      String prev = previewListElements(program, facts, names, cids, addr, obj, len);
      return "Array[" + len + "]" + (prev.isEmpty() ? "" : " " + prev);
    }
    if (isConstMap(program, facts, names, cids, addr, obj, cid)) {
      int pairs = constMapPairCount(program, facts, addr, obj);
      return "ConstMap" + constCollectionTypeArgs(program, facts, names, cids, addr, obj)
          + (pairs >= 0 ? "[" + pairs + "]" : "");
    }
    if (depth < 2) {
      Address clsRec = findInstanceClass(program, facts, names, addr);
      if (clsRec != null) {
        String clsName = names == null ? null : names.getString(clsRec);
        if (clsName != null && clsName.startsWith("Class ")) clsName = clsName.substring(6);
        String shortCls = clsName == null ? "Instance" : stripPrivateKeys(shortDartName(clsName, 1));
        if (clsName != null && (clsName.equals("SDK::_internal::Symbol") || clsName.endsWith("::Symbol"))) {
          String sym = firstSlotString(program, facts, addr, obj);
          if (sym != null) return "Symbol(" + previewString(sym, 40) + ")";
        }
        String enumVal = findEnumName(program, facts, clsRec, addr, obj);
        if (enumVal != null && !enumVal.isEmpty()) return shortCls + "." + enumVal;
        return "const " + shortCls;
      }
    }
    if (objName != null) return objName;
    return DartObjectGraph.describe(program, addr);
  }

  private static List<ClassRef> singleClass(ClassRef ref) {
    return ref == null ? List.of() : List.of(ref);
  }

  private static ClassRef buildClassRef(Program program, StringPropertyMap facts,
      StringPropertyMap names, Address classRec) {
    if (classRec == null) return null;
    Address resolved = classRec;
    String raw = facts.getString(resolved);
    String name = names == null ? null : names.getString(resolved);
    if (raw == null && name == null) {
      Address inherited = followInherited(program, resolved);
      if (inherited != null) {
        resolved = inherited;
        raw = facts.getString(resolved);
        name = names == null ? null : names.getString(resolved);
      }
    }
    String qualified = null;
    if (name != null && name.startsWith("Class ")) {
      qualified = name.substring(6);
    }
    String typePath = null;
    JsonObject obj = parseObject(raw);
    if (obj != null && obj.has("layout") && obj.get("layout").isJsonObject()) {
      String candidate = str(obj.getAsJsonObject("layout"), "typePath");
      if (candidate != null && program.getDataTypeManager().getDataType(candidate) instanceof Structure) {
        typePath = candidate;
      }
    }
    if (qualified == null && typePath == null) return null;
    return new ClassRef(resolved, qualified, typePath);
  }

  private static ClassRef resolveOwnerClass(Program program, StringPropertyMap facts,
      StringPropertyMap names, Address target, JsonObject obj, int depth) {
    if (target == null || obj == null || depth > 4) return null;
    int ownerRef = -1;
    if (obj.has("object") && obj.get("object").isJsonObject()) {
      var o = obj.getAsJsonObject("object");
      if (o.has("ownerRefId")) ownerRef = o.get("ownerRefId").getAsInt();
      else if (o.has("ownerRef")) ownerRef = o.get("ownerRef").getAsInt();
    }
    if (ownerRef <= 0 && obj.has("declaration") && obj.get("declaration").isJsonObject()) {
      var d = obj.getAsJsonObject("declaration");
      if (d.has("ownerRefId")) ownerRef = d.get("ownerRefId").getAsInt();
    }
    if (ownerRef <= 0) return null;
    Address ownerAddr = refAddress(program, target, ownerRef);
    if (ownerAddr == null) return null;
    String ownerName = names == null ? null : names.getString(ownerAddr);
    JsonObject ownerObj = parseObject(facts.getString(ownerAddr));
    if (ownerObj == null && ownerName == null) {
      Address inherited = followInherited(program, ownerAddr);
      if (inherited != null) {
        ownerAddr = inherited;
        ownerName = names == null ? null : names.getString(ownerAddr);
        ownerObj = parseObject(facts.getString(ownerAddr));
      }
    }
    if ((ownerName != null && ownerName.startsWith("Class "))
        || (ownerObj != null && "Class".equals(str(ownerObj, "kind")))) {
      return buildClassRef(program, facts, names, ownerAddr);
    }
    return resolveOwnerClass(program, facts, names, ownerAddr, ownerObj, depth + 1);
  }

  private static void collectTypeClasses(Program program, StringPropertyMap facts,
      StringPropertyMap names, Map<String, Integer> cids, Address addr, JsonObject obj, int depth,
      Set<Address> seen, Map<Address, ClassRef> out) {
    if (addr == null || obj == null || depth > MAX_TYPE_DEPTH || !seen.add(addr)) return;
    if (obj.has("typeClassRef")) {
      int clsRef = obj.get("typeClassRef").getAsInt();
      Address clsAddr = refAddress(program, addr, clsRef);
      ClassRef ref = buildClassRef(program, facts, names, clsAddr);
      if (ref != null && ref.classRecord() != null) out.putIfAbsent(ref.classRecord(), ref);
      if (obj.has("type") && obj.get("type").isJsonObject()) {
        var t = obj.getAsJsonObject("type");
        if (t.has("refs") && t.get("refs").isJsonArray()) {
          var refs = t.getAsJsonArray("refs");
          if (refs.size() >= 3) {
            int taRef = refs.get(2).getAsInt();
            if (taRef > 1) {
              Address taAddr = refAddress(program, addr, taRef);
              JsonObject taObj = taAddr == null ? null : parseObject(facts.getString(taAddr));
              if (taAddr != null && isTypeArguments(program, names, cids, taAddr, taObj, serializedCid(taObj))) {
                collectTypeArgumentClasses(program, facts, names, cids, taAddr, taObj, depth + 1, seen, out);
              }
            }
          }
        }
      }
    }
  }

  private static void collectTypeArgumentClasses(Program program, StringPropertyMap facts,
      StringPropertyMap names, Map<String, Integer> cids, Address addr, JsonObject obj, int depth,
      Set<Address> seen, Map<Address, ClassRef> out) {
    if (addr == null || obj == null || depth > MAX_TYPE_DEPTH || !seen.add(addr)) return;
    var refs = serializedRefs(obj);
    if (refs == null || refs.size() <= 1) return;
    int shown = Math.min(refs.size() - 1, 12);
    for (int i = 0; i < shown; i++) {
      int ref = refs.get(i + 1).getAsInt();
      Address elem = refAddress(program, addr, ref);
      if (elem == null) continue;
      JsonObject elemObj = parseObject(facts.getString(elem));
      if (elemObj == null) {
        Address inherited = followInherited(program, elem);
        if (inherited != null) {
          elem = inherited;
          elemObj = parseObject(facts.getString(elem));
        }
      }
      collectTypeClasses(program, facts, names, cids, elem, elemObj, depth + 1, new HashSet<>(seen), out);
    }
  }

  private static List<ClassRef> constCollectionClasses(Program program, StringPropertyMap facts,
      StringPropertyMap names, Map<String, Integer> cids, Address target, JsonObject obj) {
    var refs = serializedRefs(obj);
    if (refs == null || refs.isEmpty()) return List.of();
    int r0 = refs.get(0).getAsInt();
    if (r0 <= 1) return List.of();
    Address ta = refAddress(program, target, r0);
    if (ta == null) return List.of();
    JsonObject taObj = parseObject(facts.getString(ta));
    if (!isTypeArguments(program, names, cids, ta, taObj, serializedCid(taObj))) return List.of();
    var collected = new LinkedHashMap<Address, ClassRef>();
    collectTypeArgumentClasses(program, facts, names, cids, ta, taObj, 0, new HashSet<>(), collected);
    return List.copyOf(collected.values());
  }

  private static Address findInstanceClass(Program program, StringPropertyMap facts,
      StringPropertyMap names, Address target) {
    for (var edge : DartObjectGraph.from(program, target)) {
      if (edge.getReferenceType() != RefType.DATA) continue;
      Address to = edge.getToAddress();
      String n = names == null ? null : names.getString(to);
      if (n != null && n.startsWith("Class ")) return to;
      String f = facts.getString(to);
      if (f != null && f.contains("\"kind\":\"Class\"")) return to;
    }
    return null;
  }

  private static String formatType(Program program, StringPropertyMap facts, StringPropertyMap names,
      Map<String, Integer> cids, Address addr, JsonObject obj, int depth, Set<Address> seen) {
    if (depth > MAX_TYPE_DEPTH || !seen.add(addr)) return "…";
    if (obj == null) {
      String n = names == null ? null : names.getString(addr);
      if (n != null && n.startsWith("BaseObjects::")) return n.substring("BaseObjects::".length());
      return "?";
    }
    if (obj.has("typeClassRef")) {
      int clsRef = obj.get("typeClassRef").getAsInt();
      Address clsAddr = refAddress(program, addr, clsRef);
      String clsName = clsAddr == null || names == null ? null : names.getString(clsAddr);
      if (clsName != null && clsName.startsWith("Class ")) clsName = clsName.substring(6);
      String shortCls = clsName == null ? "Class#" + clsRef : stripPrivateKeys(shortDartName(clsName, 1));
      String typeArgs = "";
      if (obj.has("type") && obj.get("type").isJsonObject()) {
        var t = obj.getAsJsonObject("type");
        if (t.has("refs") && t.get("refs").isJsonArray()) {
          var refs = t.getAsJsonArray("refs");
          if (refs.size() >= 3) {
            int taRef = refs.get(2).getAsInt();
            if (taRef > 1) {
              Address taAddr = refAddress(program, addr, taRef);
              if (taAddr != null) {
                JsonObject taObj = parseObject(facts.getString(taAddr));
                if (isTypeArguments(program, names, cids, taAddr, taObj, serializedCid(taObj))) {
                  typeArgs = formatTypeArguments(program, facts, names, cids, taAddr, taObj, depth + 1, seen);
                }
              }
            }
          }
        }
      }
      return shortCls + typeArgs;
    }
    if (obj.has("signature") && obj.get("signature").isJsonObject()) {
      var sig = obj.getAsJsonObject("signature");
      int fixed = sig.has("numFixed") ? sig.get("numFixed").getAsInt() : 0;
      int opt = sig.has("numOptional") ? sig.get("numOptional").getAsInt() : 0;
      return "Fn(" + fixed + (opt > 0 ? "+" + opt : "") + ")";
    }
    int cid = serializedCid(obj);
    if (isTypeParameter(program, cids, obj, cid, facts, addr)) return "T";
    if (matchesCid(cids, "recordType", cid)) return "Record";
    return "?";
  }

  private static String formatTypeArguments(Program program, StringPropertyMap facts,
      StringPropertyMap names, Map<String, Integer> cids, Address addr, JsonObject obj, int depth,
      Set<Address> seen) {
    if (depth > MAX_TYPE_DEPTH || !seen.add(addr)) return "<…>";
    var refs = serializedRefs(obj);
    if (refs == null || refs.size() <= 1) return "<>";
    int count = refs.size() - 1; // refs[0] is instantiations cache array
    int shown = Math.min(count, MAX_TYPE_ARGS);
    var parts = new ArrayList<String>(shown);
    for (int i = 0; i < shown; i++) {
      int ref = refs.get(i + 1).getAsInt();
      Address elem = refAddress(program, addr, ref);
      JsonObject elemObj = elem == null ? null : parseObject(facts.getString(elem));
      parts.add(elem == null ? "?" : formatType(program, facts, names, cids, elem, elemObj, depth + 1, new HashSet<>(seen)));
    }
    if (count > shown) parts.add("…+" + (count - shown));
    return "<" + String.join(",", parts) + ">";
  }

  private static String formatFieldName(Program program, StringPropertyMap facts,
      StringPropertyMap names, Address target, JsonObject obj, String objName) {
    String fieldName = objName != null && objName.startsWith("Field ")
        ? objName.substring(6) : "field";
    String ownerName = null;
    if (obj != null) {
      JsonObject decl = obj.has("object") && obj.get("object").isJsonObject()
          ? obj.getAsJsonObject("object")
          : (obj.has("declaration") && obj.get("declaration").isJsonObject()
              ? obj.getAsJsonObject("declaration") : null);
      if (decl != null && decl.has("ownerRefId")) {
        int ownerRef = decl.get("ownerRefId").getAsInt();
        if (ownerRef > 0) {
          Address ownerAddr = refAddress(program, target, ownerRef);
          String rawOwner = ownerAddr == null || names == null ? null : names.getString(ownerAddr);
          if (rawOwner != null) {
            if (rawOwner.startsWith("Class ")) ownerName = shortDartName(rawOwner.substring(6), 1);
            else if (rawOwner.startsWith("Library ")) ownerName = shortDartName(rawOwner.substring(8), 1);
          }
        }
      }
    }
    return ownerName != null && !ownerName.isEmpty() ? ownerName + "." + fieldName : fieldName;
  }

  private static String formatFieldStorage(JsonObject obj) {
    if (obj == null || !obj.has("storage") || !obj.get("storage").isJsonObject()) return "";
    var st = obj.getAsJsonObject("storage");
    boolean isStatic = st.has("isStatic") && st.get("isStatic").getAsBoolean();
    if (!st.has("offsetOrId") || !st.get("offsetOrId").isJsonPrimitive()) {
      return isStatic ? " [static]" : "";
    }
    long v = st.get("offsetOrId").getAsLong();
    return isStatic ? " [static #" + v + "]" : " [off +0x" + Long.toHexString(v) + "]";
  }

  private static String formatFunctionName(Program program, StringPropertyMap facts,
      StringPropertyMap names, Address target, JsonObject obj, String objName, Address fnAddr) {
    if (fnAddr != null) {
      var fn = program.getFunctionManager().getFunctionAt(fnAddr);
      if (fn != null) return fn.getName(true);
    }
    String fnName = objName != null && objName.startsWith("Function ")
        ? objName.substring(9) : "fn";
    if (obj != null && obj.has("declaration") && obj.get("declaration").isJsonObject()) {
      var decl = obj.getAsJsonObject("declaration");
      if (decl.has("ownerRefId")) {
        int ownerRef = decl.get("ownerRefId").getAsInt();
        if (ownerRef > 0) {
          Address ownerAddr = refAddress(program, target, ownerRef);
          String rawOwner = ownerAddr == null || names == null ? null : names.getString(ownerAddr);
          if (rawOwner != null) {
            String owner = rawOwner.replaceFirst("^(Class|Library|Function) ", "");
            return shortDartName(owner, 1) + "::" + fnName;
          }
        }
      }
    }
    return fnName;
  }

  private static Address resolveCodeFunction(Program program, Address codeRecord) {
    Address resolved = null;
    for (var edge : DartObjectGraph.from(program, codeRecord)) {
      if (edge.getReferenceType() != RefType.DATA) continue;
      Address to = edge.getToAddress();
      if (program.getFunctionManager().getFunctionAt(to) == null) continue;
      if (resolved != null && !resolved.equals(to)) return null;
      resolved = to;
    }
    return resolved;
  }

  private static Address resolveFunctionTarget(Program program, Address funcRecord) {
    Address resolved = null;
    for (var edge : DartObjectGraph.from(program, funcRecord)) {
      if (edge.getReferenceType() != RefType.DATA) continue;
      Address to = edge.getToAddress();
      if (program.getFunctionManager().getFunctionAt(to) != null) {
        if (resolved != null && !resolved.equals(to)) return null;
        resolved = to;
      }
    }
    if (resolved != null) return resolved;
    // Follow Function -> Code -> executable entry
    for (var edge : DartObjectGraph.from(program, funcRecord)) {
      if (edge.getReferenceType() != RefType.DATA) continue;
      Address to = edge.getToAddress();
      if (!DartObjectGraph.isIdentity(program, to)) continue;
      Address codeFn = resolveCodeFunction(program, to);
      if (codeFn != null) {
        if (resolved != null && !resolved.equals(codeFn)) return null;
        resolved = codeFn;
      }
    }
    return resolved;
  }

  private static Address findClosureFunction(Program program, StringPropertyMap facts,
      StringPropertyMap names, Map<String, Integer> cids, Address target, JsonObject obj, int cid) {
    boolean knownClosure = matchesCid(cids, "closure", cid);
    if (!knownClosure && (obj == null || obj.has("declaration") || obj.has("kind")
        || obj.has("instanceSlots"))) {
      return null;
    }
    var refs = serializedRefs(obj);
    if (refs == null || refs.size() < 4 || refs.size() > 7) return null;
    for (int i = 0; i < refs.size(); i++) {
      int r = refs.get(i).getAsInt();
      if (r <= 1) continue;
      Address a = refAddress(program, target, r);
      if (a == null) continue;
      String n = names == null ? null : names.getString(a);
      if (n != null && n.startsWith("Function ")) return a;
      String f = facts.getString(a);
      if (f != null && f.contains("\"functionInfo\"")) return a;
    }
    return null;
  }

  private static boolean isTypeArguments(Program program, StringPropertyMap names,
      Map<String, Integer> cids, Address target, JsonObject obj, int cid) {
    if (matchesCid(cids, "typeArguments", cid)) return true;
    var refs = serializedRefs(obj);
    if (refs == null || refs.isEmpty() || names == null) return false;
    Address first = refAddress(program, target, refs.get(0).getAsInt());
    if (first == null) return false;
    String n = names.getString(first);
    return "BaseObjects::empty_instantiations_cache_array".equals(n);
  }

  private static boolean isSubtypeTestCache(Program program, StringPropertyMap names,
      Map<String, Integer> cids, Address target, JsonObject obj, int cid) {
    if (matchesCid(cids, "subtypeTestCache", cid)) return true;
    var refs = serializedRefs(obj);
    if (refs == null || refs.isEmpty() || names == null) return false;
    Address first = refAddress(program, target, refs.get(0).getAsInt());
    if (first == null) return false;
    String n = names.getString(first);
    return "BaseObjects::empty_subtype_test_cache_array".equals(n);
  }

  private static boolean isTypeParameter(Program program, Map<String, Integer> cids, JsonObject obj,
      int cid, StringPropertyMap facts, Address target) {
    if (matchesCid(cids, "typeParameter", cid)) return true;
    if (obj == null || !obj.has("serialized") || obj.has("kind") || obj.has("type")
        || obj.has("signature") || obj.has("declaration") || obj.has("instanceSlots")) return false;
    var ser = obj.getAsJsonObject("serialized");
    var refs = ser.has("references") ? ser.getAsJsonArray("references") : null;
    var scalars = ser.has("scalars") ? ser.getAsJsonArray("scalars") : null;
    if (refs == null || scalars == null || refs.size() != 3 || scalars.size() != 3) return false;
    Address ref1 = refAddress(program, target, refs.get(1).getAsInt());
    if (ref1 == null) return false;
    String f1 = facts.getString(ref1);
    return f1 != null && f1.contains("\"integer\"");
  }

  private static boolean isConstMap(Program program, StringPropertyMap facts,
      StringPropertyMap names, Map<String, Integer> cids, Address target, JsonObject obj, int cid) {
    if (matchesCid(cids, "constMap", cid)) return true;
    if (obj == null || obj.has("kind") || obj.has("instanceSlots") || obj.has("declaration")) return false;
    var refs = serializedRefs(obj);
    var scalars = serializedScalars(obj);
    if (refs == null || refs.size() != 5 || (scalars != null && !scalars.isEmpty())) return false;
    Address ta = refAddress(program, target, refs.get(0).getAsInt());
    Address arr = refAddress(program, target, refs.get(2).getAsInt());
    if (ta == null || arr == null) return false;
    JsonObject taObj = parseObject(facts.getString(ta));
    JsonObject arrObj = parseObject(facts.getString(arr));
    return isTypeArguments(program, names, cids, ta, taObj, serializedCid(taObj))
        && (isImmutableArray(cids, serializedCid(arrObj))
            || isMutableArray(program, facts, names, cids, arr, arrObj, serializedCid(arrObj)));
  }

  private static int constMapPairCount(Program program, StringPropertyMap facts, Address target,
      JsonObject obj) {
    var refs = serializedRefs(obj);
    if (refs == null || refs.size() < 3) return -1;
    Address arr = refAddress(program, target, refs.get(2).getAsInt());
    if (arr == null) return -1;
    int len = listLength(parseObject(facts.getString(arr)));
    return len >= 0 ? len / 2 : -1;
  }

  private static String constCollectionTypeArgs(Program program, StringPropertyMap facts,
      StringPropertyMap names, Map<String, Integer> cids, Address target, JsonObject obj) {
    var refs = serializedRefs(obj);
    if (refs == null || refs.isEmpty()) return "";
    int r0 = refs.get(0).getAsInt();
    if (r0 <= 1) return "";
    Address ta = refAddress(program, target, r0);
    if (ta == null) return "";
    JsonObject taObj = parseObject(facts.getString(ta));
    if (!isTypeArguments(program, names, cids, ta, taObj, serializedCid(taObj))) return "";
    return formatTypeArguments(program, facts, names, cids, ta, taObj, 0, new HashSet<>());
  }

  private static boolean isImmutableArray(Map<String, Integer> cids, int cid) {
    return matchesCid(cids, "immutableArray", cid);
  }

  private static boolean isMutableArray(Program program, StringPropertyMap facts,
      StringPropertyMap names, Map<String, Integer> cids, Address target, JsonObject obj, int cid) {
    if (matchesCid(cids, "array", cid)) return true;
    // Legacy pre-CID-table structural fallback: never claim immutability without kImmutableArrayCid.
    if (!cids.isEmpty()) return false;
    if (obj == null || obj.has("kind") || obj.has("instanceSlots") || obj.has("declaration")
        || obj.has("type") || obj.has("signature")) return false;
    var refs = serializedRefs(obj);
    var scalars = serializedScalars(obj);
    if (refs == null || scalars == null || scalars.size() != 2 || scalars.get(1).getAsLong() != -1L) {
      return false;
    }
    long len = scalars.get(0).getAsLong();
    if (len < 0 || refs.size() != len + 1) return false;
    Address r0 = refAddress(program, target, refs.get(0).getAsInt());
    if (r0 == null) return false;
    String n0 = names == null ? null : names.getString(r0);
    if ("BaseObjects::null".equals(n0)) return true;
    JsonObject r0Obj = parseObject(facts.getString(r0));
    return isTypeArguments(program, names, cids, r0, r0Obj, serializedCid(r0Obj));
  }

  private static int listLength(JsonObject obj) {
    var scalars = serializedScalars(obj);
    if (scalars != null && !scalars.isEmpty()) {
      long len = scalars.get(0).getAsLong();
      if (len >= 0 && len <= Integer.MAX_VALUE) return (int) len;
    }
    var refs = serializedRefs(obj);
    return refs != null && refs.size() > 0 ? refs.size() - 1 : 0;
  }

  private static String previewListElements(Program program, StringPropertyMap facts,
      StringPropertyMap names, Map<String, Integer> cids, Address target, JsonObject obj, int len) {
    var refs = serializedRefs(obj);
    if (refs == null || len <= 0 || refs.size() <= 1) return "";
    int shown = Math.min(len, 3);
    var items = new ArrayList<String>(shown);
    for (int i = 0; i < shown && i + 1 < refs.size(); i++) {
      int r = refs.get(i + 1).getAsInt();
      String s = resolveRefString(program, facts, target, r);
      if (s != null) {
        items.add(previewString(s, 20));
        continue;
      }
      Address a = refAddress(program, target, r);
      String n = a == null || names == null ? null : names.getString(a);
      if (n != null && n.startsWith("BaseObjects::")) {
        items.add(n.substring("BaseObjects::".length()));
        continue;
      }
      JsonObject eo = a == null ? null : parseObject(facts.getString(a));
      if (eo != null && eo.has("integer")) {
        items.add(String.valueOf(eo.get("integer").getAsLong()));
      } else if (eo != null && eo.has("typeClassRef")) {
        items.add(formatType(program, facts, names, cids, a, eo, 1, new HashSet<>()));
      } else {
        return ""; // keep listing compact when elements are opaque objects
      }
    }
    if (len > shown) items.add("…");
    return "[" + String.join(", ", items) + "]";
  }

  private static String extractDoubleValue(JsonObject obj) {
    if (obj != null) {
      if (obj.has("doubleBits") && obj.get("doubleBits").isJsonPrimitive()) {
        return formatDouble(Double.longBitsToDouble(obj.get("doubleBits").getAsLong()));
      }
      var scalars = serializedScalars(obj);
      if (scalars != null && !scalars.isEmpty()) {
        return formatDouble(Double.longBitsToDouble(scalars.get(0).getAsLong()));
      }
    }
    return "?";
  }

  private static String formatImmediateDoubleHint(long imm) {
    // Only display a double hint for plausible finite IEEE-754 double bit patterns
    // (non-zero exponent and not all-ones NaN/Inf, excluding tiny integers/masks).
    int exp = (int) ((imm >>> 52) & 0x7ffL);
    if (exp < 0x380 || exp > 0x47f) return null; // outside ~[2^-127, 2^128]
    double d = Double.longBitsToDouble(imm);
    return Double.isFinite(d) ? formatDouble(d) : null;
  }

  private static String formatDouble(double d) {
    if (d == 0.0) return Double.doubleToRawLongBits(d) < 0 ? "-0.0" : "0.0";
    return Double.toString(d);
  }

  private static boolean isPatchable(String entryKind, int bits, int stableBits) {
    if ("EMPTY".equals(entryKind) || "NATIVE".equals(entryKind)) return true;
    int notPatchableBit = (stableBits >= 0 && (stableBits & 0x80) != 0) ? 0x80 : 0x10;
    return (bits & notPatchableBit) == 0;
  }

  private static Map<String, Integer> loadCids(Program program, Address record) {
    var block = program.getMemory().getBlock(record);
    if (block == null || !block.getName().startsWith("DartObjects_")) return Map.of();
    String scope = block.getName().substring("DartObjects_".length());
    String raw = program.getOptions("ghidart.L2").getString("ghidart.L2." + scope + ".cids", null);
    if (raw == null || raw.isEmpty()) return Map.of();
    try {
      var obj = JsonParser.parseString(raw).getAsJsonObject();
      var map = new HashMap<String, Integer>();
      for (var e : obj.entrySet()) {
        if (e.getValue().isJsonPrimitive() && e.getValue().getAsJsonPrimitive().isNumber()) {
          map.put(e.getKey(), e.getValue().getAsInt());
        }
      }
      return map;
    } catch (RuntimeException e) {
      return Map.of();
    }
  }

  private static boolean matchesCid(Map<String, Integer> cids, String key, int cid) {
    Integer expected = cids.get(key);
    return expected != null && expected > 0 && expected == cid;
  }

  private static int serializedCid(JsonObject obj) {
    if (obj == null || !obj.has("serialized") || !obj.get("serialized").isJsonObject()) return -1;
    var ser = obj.getAsJsonObject("serialized");
    return ser.has("cid") ? ser.get("cid").getAsInt() : -1;
  }

  private static JsonArray serializedRefs(JsonObject obj) {
    if (obj == null || !obj.has("serialized") || !obj.get("serialized").isJsonObject()) return null;
    var ser = obj.getAsJsonObject("serialized");
    return ser.has("references") && ser.get("references").isJsonArray()
        ? ser.getAsJsonArray("references") : null;
  }

  private static JsonArray serializedScalars(JsonObject obj) {
    if (obj == null || !obj.has("serialized") || !obj.get("serialized").isJsonObject()) return null;
    var ser = obj.getAsJsonObject("serialized");
    return ser.has("scalars") && ser.get("scalars").isJsonArray()
        ? ser.getAsJsonArray("scalars") : null;
  }

  private static Address refAddress(Program program, Address sibling, int refId) {
    if (refId <= 0) return null;
    var block = program.getMemory().getBlock(sibling);
    if (block == null) return null;
    return block.getStart().add((long) refId * 8L);
  }

  private static Address followInherited(Program program, Address identity) {
    var sourceBlock = program.getMemory().getBlock(identity);
    if (sourceBlock == null) return null;
    for (var edge : DartObjectGraph.from(program, identity)) {
      if (edge.getReferenceType() != RefType.DATA) continue;
      Address to = edge.getToAddress();
      var toBlock = program.getMemory().getBlock(to);
      if (toBlock != null && !toBlock.equals(sourceBlock)
          && toBlock.getName().startsWith("DartObjects_")) {
        return to;
      }
    }
    return null;
  }

  private static boolean isTypedDataView(Map<String, Integer> cids, int cid) {
    if (matchesCid(cids, "typedDataView", cid)) return true;
    Integer start = cids.get("typedDataInt8ArrayCid");
    Integer end = cids.get("byteDataViewCid");
    Integer stride = cids.get("typedDataCidStride");
    if (end != null && end > 0 && cid == end) return true;
    if (start != null && end != null && stride != null && start > 0 && end > start && stride > 0) {
      return cid >= start && cid < end && (cid - start) % stride == 1;
    }
    return false;
  }

  private static boolean isTypedData(Map<String, Integer> cids, JsonObject obj, int cid) {
    if (matchesCid(cids, "typedData", cid) || matchesCid(cids, "externalTypedData", cid)) {
      return true;
    }
    Integer start = cids.get("typedDataInt8ArrayCid");
    Integer end = cids.get("byteDataViewCid");
    Integer stride = cids.get("typedDataCidStride");
    if (start != null && end != null && stride != null && start > 0 && end > start && stride > 0) {
      if (cid >= start && cid < end) {
        int lane = (cid - start) % stride;
        return lane == 0 || lane == 2; // Internal TypedData (0) or ExternalTypedData (2)
      }
      return false;
    }
    if (obj == null || !obj.has("serialized") || !obj.get("serialized").isJsonObject()
        || obj.has("kind") || obj.has("instanceSlots") || obj.has("declaration")) return false;
    var ser = obj.getAsJsonObject("serialized");
    int dataOffset = ser.has("dataOffset") ? ser.get("dataOffset").getAsInt() : -1;
    int dataLength = ser.has("dataLength") ? ser.get("dataLength").getAsInt() : 0;
    var refs = serializedRefs(obj);
    var scalars = serializedScalars(obj);
    if (dataOffset < 0 || dataLength <= 0 || (refs != null && !refs.isEmpty())
        || scalars == null || scalars.size() < 2) return false;
    long len = scalars.get(0).getAsLong();
    long elemSize = scalars.get(1).getAsLong();
    return len > 0 && elemSize > 0 && len * elemSize == dataLength;
  }

  private static boolean isRecord(Map<String, Integer> cids, JsonObject obj, int cid) {
    if (matchesCid(cids, "record", cid)) return true;
    if (obj == null || obj.has("kind") || obj.has("instanceSlots") || obj.has("declaration")
        || obj.has("type") || obj.has("signature") || obj.has("integer")) return false;
    var refs = serializedRefs(obj);
    var scalars = serializedScalars(obj);
    if (refs == null || refs.isEmpty() || scalars == null || scalars.size() != 1) return false;
    long shape = scalars.get(0).getAsLong();
    return shape > 0 && (shape & 0xffffL) == refs.size();
  }

  private static boolean isLibraryPrefix(Map<String, Integer> cids, JsonObject obj, int cid) {
    if (matchesCid(cids, "libraryPrefix", cid)) return true;
    if (obj == null || !obj.has("declaration") || !obj.get("declaration").isJsonObject()
        || obj.has("kind") || obj.has("functionInfo") || obj.has("callSite")) return false;
    var decl = obj.getAsJsonObject("declaration");
    int nameRef = decl.has("nameRefId") ? decl.get("nameRefId").getAsInt() : -1;
    int ownerRef = decl.has("ownerRefId") ? decl.get("ownerRefId").getAsInt() : -1;
    int sigRef = decl.has("signatureRefId") ? decl.get("signatureRefId").getAsInt() : -1;
    var refs = serializedRefs(obj);
    var scalars = serializedScalars(obj);
    return nameRef > 0 && ownerRef < 0 && sigRef < 0
        && refs != null && refs.size() == 2 && scalars != null && scalars.size() == 2;
  }

  private static Address findFileDataEdge(Program program, Address target) {
    for (var edge : DartObjectGraph.from(program, target)) {
      if (edge.getReferenceType() != RefType.DATA) continue;
      Address to = edge.getToAddress();
      if (!DartObjectGraph.isIdentity(program, to)) {
        var block = program.getMemory().getBlock(to);
        if (block != null && block.isLoaded() && block.isInitialized() && !block.isArtificial()) {
          return to;
        }
      }
    }
    return null;
  }

  private static String previewRecordFields(Program program, StringPropertyMap facts,
      StringPropertyMap names, Map<String, Integer> cids, Address target, JsonArray refs) {
    if (refs == null || refs.isEmpty()) return "()";
    int shown = Math.min(refs.size(), 3);
    var items = new ArrayList<String>(shown);
    for (int i = 0; i < shown; i++) {
      Address a = refAddress(program, target, refs.get(i).getAsInt());
      items.add(describeValueRef(program, facts, names, cids, a, 1));
    }
    if (refs.size() > shown) items.add("…");
    return "(" + String.join(", ", items) + ")";
  }

  private static String resolveRefString(Program program, StringPropertyMap facts, Address sibling,
      int refId) {
    Address a = refAddress(program, sibling, refId);
    if (a == null) return null;
    JsonObject obj = parseObject(facts.getString(a));
    if (obj == null) return null;
    if (obj.has("payload")) {
      Address payload = program.getAddressFactory().getAddress(str(obj, "payload"));
      if (payload != null) {
        String s = readFileString(program, payload);
        if (s != null) return s;
      }
    }
    if (obj.has("length") && obj.get("length").isJsonPrimitive() && obj.get("length").getAsInt() == 0
        && "String".equals(str(obj, "kind"))) {
      return "";
    }
    if (obj.has("inheritedString") && obj.get("inheritedString").isJsonObject()) {
      return str(obj.getAsJsonObject("inheritedString"), "value");
    }
    return null;
  }

  private static String readFileString(Program program, Address payload) {
    var data = program.getListing().getDefinedDataAt(payload);
    if (data == null || !data.hasStringValue()) return null;
    var block = program.getMemory().getBlock(data.getAddress());
    if (block == null || !block.isLoaded() || !block.isInitialized() || block.isArtificial()) {
      return null;
    }
    return data.getValue() instanceof String s ? s : null;
  }

  private static String previewString(String value, int maxCodePoints) {
    int count = value.codePointCount(0, value.length());
    int end = value.offsetByCodePoints(0, Math.min(maxCodePoints, count));
    return JSON.toJson(value.substring(0, end)) + (end < value.length() ? "…" : "");
  }

  private static String symbolName(Program program, Address addr) {
    var sym = program.getSymbolTable().getPrimarySymbol(addr);
    return sym != null ? sym.getName(true) : addr.toString();
  }

  private static String shortDartName(String qualified, int trailingSegments) {
    if (qualified == null || qualified.isEmpty()) return "";
    String[] parts = qualified.split("::");
    int start = Math.max(0, parts.length - trailingSegments);
    var sb = new StringBuilder();
    for (int i = start; i < parts.length; i++) {
      if (sb.length() > 0) sb.append("::");
      sb.append(parts[i]);
    }
    return sb.toString();
  }

  private static String stripPrivateKeys(String text) {
    return text == null ? "" : text.replaceAll("@[0-9]{4,}", "");
  }

  private static String sanitizeId(String text) {
    if (text == null || text.isEmpty()) return "obj";
    var sb = new StringBuilder(text.length());
    for (int i = 0; i < text.length(); i++) {
      char c = text.charAt(i);
      if (Character.isLetterOrDigit(c) || c == '_') sb.append(c);
      else sb.append('_');
    }
    return sb.toString();
  }

  private static String boundToken(String token, long ppOffset) {
    if (token == null) return null;
    String cleaned = token.replace('\n', ' ').replace('\r', ' ').trim();
    if (cleaned.length() <= MAX_TOKEN_LEN) return cleaned;
    return cleaned.substring(0, MAX_TOKEN_LEN - 1) + "…";
  }

  private static JsonObject parseObject(String raw) {
    if (raw == null || raw.isEmpty()) return null;
    try {
      return JsonParser.parseString(raw).getAsJsonObject();
    } catch (RuntimeException e) {
      return null;
    }
  }

  private static String str(JsonObject obj, String key) {
    return obj != null && obj.has(key) && obj.get(key).isJsonPrimitive()
        ? obj.get(key).getAsString() : null;
  }
}
