package ghidart.snapshot;

import com.google.gson.Gson;
import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.DataTypeComponent;
import ghidra.program.model.data.Structure;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.RefType;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Single read-only semantic resolver for Dart ObjectPool slots.
 *
 * <p>Reads persisted L2 facts exclusively through {@link DartObjectFacts} and
 * file-backed Listing string data. Display text (EOL comments or user symbol
 * names) never drives object classification or CPOOLREF lifting.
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

  /** Slot-level coordinate and mutability, separate from the target Dart object's own semantics. */
  private record SlotMeta(
      Address record,
      Address model,
      int poolRef,
      int index,
      long ppOffset,
      String entryKind,
      boolean stable,
      boolean patchable,
      int bits,
      long immediate,
      int refId) {

    String patchSuffix() {
      return patchable ? " (patchable)" : "";
    }

    SlotInfo build(Kind kind, Address targetRecord, Address fileTarget, String summary,
        String decompilerToken, String slotTag, String valueSourceKind, List<ClassRef> classes) {
      return new SlotInfo(record, model, poolRef, index, ppOffset, entryKind, stable, patchable,
          immediate, refId, targetRecord, fileTarget, kind, summary, decompilerToken, null, null,
          slotTag, valueSourceKind, classes == null ? List.of() : classes);
    }

    SlotInfo build(Kind kind, Address targetRecord, String summary, String decompilerToken,
        String slotTag, String valueSourceKind) {
      return build(kind, targetRecord, null, summary, decompilerToken, slotTag, valueSourceKind, List.of());
    }

    SlotInfo buildUnknown(Address targetRecord, String summary) {
      return new SlotInfo(record, model, poolRef, index, ppOffset, entryKind, false, patchable,
          0L, refId, targetRecord, null, Kind.UNKNOWN, summary, null, null, null, "Obj", "unknown", List.of());
    }
  }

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
    var ctx = DartObjectFacts.open(program);
    if (ctx == null || address == null) return null;
    Address record = locateSlotRecord(ctx, address);
    return record == null ? null : describeSlotRecord(ctx, record);
  }

  /** Resolve a PP slot directly when the DartObjects_* slot record is already known. */
  public static SlotInfo describeSlotRecord(Program program, Address record) {
    var ctx = DartObjectFacts.open(program);
    return ctx == null || record == null ? null : describeSlotRecord(ctx, record);
  }

  /** Fast batch entry point reusing one task-local {@link DartObjectFacts} context (cached CIDs). */
  public static SlotInfo describeSlotRecord(DartObjectFacts ctx, Address record) {
    if (ctx == null || record == null) return null;
    JsonObject slot = ctx.jsonAt(record);
    if (slot == null || !slot.has("poolRef") || !slot.has("index") || !slot.has("kind")) return null;

    var program = ctx.program();
    int poolRef = slot.get("poolRef").getAsInt();
    int index = slot.get("index").getAsInt();
    long ppOffset = DartClusterParser.PoolEntry.byteOffsetFromUntaggedPool(index);
    String entryKind = slot.get("kind").getAsString();
    int bits = slot.has("bits") ? slot.get("bits").getAsInt() : 0;
    int stableBits = slot.has("stableTaggedBits") ? slot.get("stableTaggedBits").getAsInt() : -1;
    long imm = slot.has("imm") ? slot.get("imm").getAsLong() : 0L;
    int refId = slot.has("refId") ? slot.get("refId").getAsInt() : 0;
    Address model = DartObjectGraph.slotPeer(program, record);

    boolean patchable = DartObjectFacts.isPoolSlotPatchable(slot, entryKind, bits, stableBits);
    boolean stable = switch (entryKind) {
      case "TAGGED" -> DartObjectFacts.isStableTaggedSlot(slot);
      case "IMMEDIATE" -> !patchable;
      default -> false;
    };
    var meta = new SlotMeta(record, model, poolRef, index, ppOffset, entryKind,
        stable, patchable, bits, imm, refId);

    if ("EMPTY".equals(entryKind)) {
      return meta.build(Kind.EMPTY, null, "EMPTY (runtime-filled)", null, "Empty", "empty");
    }
    if ("NATIVE".equals(entryKind)) {
      return meta.build(Kind.NATIVE, null, "NATIVE (runtime entry)", null, "Native", "native");
    }
    if ("IMMEDIATE".equals(entryKind)) {
      String hex = "0x" + Long.toHexString(imm);
      String doubleHint = formatImmediateDoubleHint(imm);
      String summary = hex + (doubleHint != null ? " (double " + doubleHint + ")" : "") + meta.patchSuffix();
      return meta.build(Kind.IMMEDIATE, null, summary, null, "Imm", "immediate");
    }
    if (!"TAGGED".equals(entryKind)) {
      return new SlotInfo(record, model, poolRef, index, ppOffset, entryKind, false, true, 0L, refId,
          null, null, Kind.UNKNOWN, entryKind + " bits=0x" + Integer.toHexString(bits),
          null, null, null, "Slot", "unknown", List.of());
    }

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

    if (directFileData != null) {
      String text = readFileString(program, directFileData);
      if (text != null) {
        return buildStringInfo(meta, targetRecord, directFileData, text);
      }
    }
    if (targetRecord == null) {
      return meta.buildUnknown(null,
          "TAGGED bits=0x" + Integer.toHexString(bits) + " ref #" + refId + meta.patchSuffix());
    }
    return describeTaggedTarget(ctx, meta, targetRecord);
  }

  private static Address locateSlotRecord(DartObjectFacts ctx, Address address) {
    Address peer = DartObjectGraph.slotPeer(ctx.program(), address);
    if (peer != null && ctx.hasPoolRef(peer)) return peer;
    if (ctx.hasPoolRef(address)) return address;
    Address found = null;
    for (var edge : DartObjectGraph.from(ctx.program(), address)) {
      if (edge.getReferenceType() != RefType.READ) continue;
      if (!ctx.hasPoolRef(edge.getToAddress())) continue;
      if (found != null && !found.equals(edge.getToAddress())) return null;
      found = edge.getToAddress();
    }
    return found;
  }

  private static SlotInfo describeTaggedTarget(DartObjectFacts ctx, SlotMeta meta, Address rawTarget) {
    var program = ctx.program();
    var resolved = ctx.resolve(rawTarget);
    Address target = resolved.address();
    JsonObject obj = resolved.json();
    int cid = resolved.cid();
    Map<String, Integer> cids = resolved.cids();
    String patchSuffix = meta.patchSuffix();

    // 1. BaseObjects (null, true, false, empty_array, etc.)
    String baseRole = ctx.baseRole(resolved);
    if (baseRole != null) {
      String summary = meta.patchable() && "null".equals(baseRole)
          ? "null (patchable; runtime cache)"
          : "BaseObjects::" + baseRole + patchSuffix;
      String token = meta.stable() ? "Dart::" + sanitizeId(baseRole) : null;
      String tag = "null".equals(baseRole) ? (meta.patchable() ? "Cache" : "Null") : "Base";
      return meta.build(Kind.BASE_OBJECT, target, summary, token, tag, "base");
    }

    // 2. String (file-backed, empty "", or inherited)
    if (obj != null && ("String".equals(DartObjectFacts.str(obj, "kind")) || obj.has("inheritedString"))) {
      Address payload = null;
      String text = null;
      if (obj.has("payload")) {
        payload = program.getAddressFactory().getAddress(DartObjectFacts.str(obj, "payload"));
        if (payload != null) text = readFileString(program, payload);
      }
      if (text == null && obj.has("length") && obj.get("length").isJsonPrimitive()
          && obj.get("length").getAsInt() == 0) {
        text = "";
      }
      if (text == null && obj.has("inheritedString") && obj.get("inheritedString").isJsonObject()) {
        text = DartObjectFacts.str(obj.getAsJsonObject("inheritedString"), "value");
      }
      if (text != null) {
        return buildStringInfo(meta, target, payload, text);
      }
    }

    // 3. Code / Field / Class / UnlinkedCall / Function declarations
    if (ctx.isCode(resolved)) {
      Address fnAddr = resolveCodeFunction(program, target);
      String full = ctx.declarationName(target, "Code ");
      if (full == null) full = fnAddr != null ? symbolName(program, fnAddr) : "code_" + meta.refId();
      String summary = "Code " + full + patchSuffix;
      String token = meta.stable()
          ? boundToken("Code::" + stripPrivateKeys(shortDartName(full, 2)), meta.ppOffset()) : null;
      var classes = singleClass(resolveOwnerClass(ctx, target, obj, 0));
      return meta.build(Kind.CODE, target, fnAddr, summary, token, "Code", "code", classes);
    }

    if (ctx.isField(resolved)) {
      String fieldFull = formatFieldName(ctx, target, obj);
      String summary = "Field " + fieldFull + formatFieldStorage(obj) + patchSuffix;
      String token = meta.stable()
          ? boundToken("Field::" + stripPrivateKeys(fieldFull), meta.ppOffset()) : null;
      var classes = singleClass(resolveOwnerClass(ctx, target, obj, 0));
      return meta.build(Kind.FIELD, target, null, summary, token, "Field", "field", classes);
    }

    if (ctx.isClass(resolved)) {
      String clsFull = ctx.declarationName(target, "Class ");
      if (clsFull == null) clsFull = "class_" + meta.refId();
      String shortCls = stripPrivateKeys(shortDartName(clsFull, 1));
      String summary = "Class " + clsFull + patchSuffix;
      String token = meta.stable() ? boundToken("Class<" + shortCls + ">", meta.ppOffset()) : null;
      var classes = singleClass(buildClassRef(ctx, target));
      return meta.build(Kind.CLASS, target, null, summary, token, "Class", "class", classes);
    }

    if (obj != null && obj.has("callSite") && obj.get("callSite").isJsonObject()) {
      String selector = DartObjectFacts.str(obj.getAsJsonObject("callSite"), "selector");
      String summary = "UnlinkedCall " + (selector != null ? selector : "#" + meta.refId()) + patchSuffix;
      String token = meta.stable()
          ? boundToken("UnlinkedCall::" + sanitizeId(selector != null ? selector : "call"), meta.ppOffset()) : null;
      return meta.build(Kind.UNLINKED_CALL, target, summary, token, "Call", "call_site");
    }

    if (ctx.isFunction(resolved)) {
      Address fnAddr = resolveFunctionTarget(program, target);
      String fnFull = formatFunctionName(ctx, target, obj, fnAddr);
      String summary = "Function " + fnFull + patchSuffix;
      String token = meta.stable()
          ? boundToken("Func::" + stripPrivateKeys(shortDartName(fnFull, 2)), meta.ppOffset()) : null;
      var classes = singleClass(resolveOwnerClass(ctx, target, obj, 0));
      return meta.build(Kind.FUNCTION, target, fnAddr, summary, token, "Func", "function", classes);
    }

    // 4. Types (Type, FunctionType, TypeArguments, SubtypeTestCache, TypeParameter, RecordType)
    if (obj != null && (obj.has("type") || obj.has("typeClassRef"))) {
      String typeText = formatType(ctx, target, obj, cids, 0, new HashSet<>());
      String summary = "Type " + typeText + patchSuffix;
      String token = meta.stable() ? boundToken("Type<" + typeText + ">", meta.ppOffset()) : null;
      var collected = new LinkedHashMap<Address, ClassRef>();
      collectTypeClasses(ctx, target, obj, cids, 0, new HashSet<>(), collected);
      return meta.build(Kind.TYPE, target, null, summary, token, "Type", "type",
          List.copyOf(collected.values()));
    }

    if (obj != null && obj.has("signature") && obj.get("signature").isJsonObject()) {
      var sig = obj.getAsJsonObject("signature");
      int fixed = sig.has("numFixed") ? sig.get("numFixed").getAsInt() : 0;
      int opt = sig.has("numOptional") ? sig.get("numOptional").getAsInt() : 0;
      String text = "Fn(" + fixed + (opt > 0 ? "+" + opt : "") + ")";
      String token = meta.stable() ? boundToken("Type<" + text + ">", meta.ppOffset()) : null;
      return meta.build(Kind.FUNCTION_TYPE, target, "FunctionType " + text + patchSuffix,
          token, "FnType", "type");
    }

    // 5. Boxed numerics (Mint, Double — NEVER PRIMITIVE, NEVER inferred from EOL comments)
    if (obj != null && obj.has("integer") && obj.get("integer").isJsonPrimitive()) {
      long v = obj.get("integer").getAsLong();
      String summary = "Mint " + v + " (0x" + Long.toHexString(v) + ")" + patchSuffix;
      String token = meta.stable() ? "Mint(" + v + ")" : null;
      return meta.build(Kind.MINT, target, summary, token, "Mint", "number");
    }

    if (DartObjectFacts.matchesCid(cids, "double", cid) || (obj != null && obj.has("doubleBits"))) {
      String dbl = extractDoubleValue(obj);
      String token = meta.stable() ? "Double(" + dbl + ")" : null;
      return meta.build(Kind.DOUBLE, target, "Double " + dbl + patchSuffix, token, "Double", "number");
    }

    if (isTypeArguments(ctx, cids, target, obj, cid)) {
      String args = formatTypeArguments(ctx, target, obj, cids, 0, new HashSet<>());
      String token = meta.stable() ? boundToken("TypeArgs" + args, meta.ppOffset()) : null;
      var collected = new LinkedHashMap<Address, ClassRef>();
      collectTypeArgumentClasses(ctx, target, obj, cids, 0, new HashSet<>(), collected);
      return meta.build(Kind.TYPE_ARGS, target, null, "TypeArguments" + args + patchSuffix,
          token, "TypeArgs", "type_args", List.copyOf(collected.values()));
    }

    if (isSubtypeTestCache(ctx, cids, target, obj, cid)) {
      String summary = "SubtypeTestCache" + (meta.patchable() ? " (patchable; runtime cache)" : "");
      String token = meta.stable() ? "SubtypeTestCache_pp_" + Long.toHexString(meta.ppOffset()) : null;
      return meta.build(Kind.SUBTYPE_TEST_CACHE, target, summary, token, "STC", "cache");
    }

    // 6. Closure
    Address closureFnRecord = findClosureFunction(ctx, cids, target, obj, cid);
    if (closureFnRecord != null || DartObjectFacts.matchesCid(cids, "closure", cid)) {
      Address fnAddr = closureFnRecord == null ? null : resolveFunctionTarget(program, closureFnRecord);
      JsonObject fnObj = closureFnRecord == null ? null : ctx.jsonAt(closureFnRecord);
      String fnName = closureFnRecord == null ? "closure_" + meta.refId()
          : formatFunctionName(ctx, closureFnRecord, fnObj, fnAddr);
      String token = meta.stable()
          ? boundToken("Closure::" + stripPrivateKeys(shortDartName(fnName, 2)), meta.ppOffset()) : null;
      var classes = closureFnRecord == null ? List.<ClassRef>of()
          : singleClass(resolveOwnerClass(ctx, closureFnRecord, fnObj, 0));
      return meta.build(Kind.CLOSURE, target, fnAddr, "Closure " + fnName + patchSuffix,
          token, "Closure", "closure", classes);
    }

    if (isTypeParameter(ctx, cids, target, obj, cid)) {
      String token = meta.stable() ? "TypeParam_pp_" + Long.toHexString(meta.ppOffset()) : null;
      return meta.build(Kind.TYPE_PARAM, target, "TypeParameter" + patchSuffix, token, "TypeParam", "type");
    }

    if (DartObjectFacts.matchesCid(cids, "recordType", cid)) {
      String token = meta.stable() ? "RecordType_pp_" + Long.toHexString(meta.ppOffset()) : null;
      return meta.build(Kind.RECORD_TYPE, target, "RecordType" + patchSuffix, token, "RecType", "type");
    }

    // 7. Collections & byte buffers (ConstMap, ConstSet, ImmutableArray vs mutable Array, TypedDataView vs TypedData)
    if (isConstMap(ctx, cids, target, obj, cid)) {
      int pairs = constMapPairCount(ctx, target, obj);
      String typeArgs = constCollectionTypeArgs(ctx, cids, target, obj);
      String summary = "ConstMap" + typeArgs + (pairs >= 0 ? "[" + pairs + "]" : "") + patchSuffix;
      String token = meta.stable() ? (pairs == 0
          ? boundToken("ConstMap" + typeArgs + "[0]", meta.ppOffset())
          : "ConstMap" + (pairs > 0 ? "_" + pairs : "") + "_pp_" + Long.toHexString(meta.ppOffset())) : null;
      var classes = constCollectionClasses(ctx, cids, target, obj);
      return meta.build(Kind.CONST_MAP, target, null, summary, token, "Map", "collection", classes);
    }

    if (DartObjectFacts.matchesCid(cids, "constSet", cid)) {
      String typeArgs = constCollectionTypeArgs(ctx, cids, target, obj);
      String token = meta.stable() ? "ConstSet_pp_" + Long.toHexString(meta.ppOffset()) : null;
      var classes = constCollectionClasses(ctx, cids, target, obj);
      return meta.build(Kind.CONST_SET, target, null, "ConstSet" + typeArgs + patchSuffix,
          token, "Set", "collection", classes);
    }

    if (isImmutableArray(cids, cid)) {
      int len = listLength(obj);
      String preview = previewListElements(ctx, cids, target, obj, len);
      String summary = "ImmutableList[" + len + "]" + (preview.isEmpty() ? "" : " " + preview) + patchSuffix;
      String token = meta.stable() ? (len == 0 ? "ConstList[0]"
          : "ConstList[" + len + "]_pp_" + Long.toHexString(meta.ppOffset())) : null;
      var classes = constCollectionClasses(ctx, cids, target, obj);
      return meta.build(Kind.IMMUTABLE_LIST, target, null, summary, token, "List", "collection", classes);
    }

    if (isMutableArray(ctx, cids, target, obj, cid)) {
      int len = listLength(obj);
      String preview = previewListElements(ctx, cids, target, obj, len);
      String summary = "Array[" + len + "]" + (preview.isEmpty() ? "" : " " + preview) + patchSuffix;
      String token = meta.stable() ? "Array[" + len + "]_pp_" + Long.toHexString(meta.ppOffset()) : null;
      var classes = constCollectionClasses(ctx, cids, target, obj);
      return meta.build(Kind.ARRAY, target, null, summary, token, "Array", "collection", classes);
    }

    if (isTypedDataView(cids, cid)) {
      // UntaggedTypedDataView serializes 3 refs: [0]=length (Smi), [1]=typed_data, [2]=offset_in_bytes (Smi).
      // Never read scalars[0]: in pre-canonical-split snapshots scalars[0] is the canonical boolean.
      var refs = DartObjectFacts.serializedRefs(obj);
      Long len = refs != null && refs.size() >= 1
          ? ctx.integerAt(ctx.refAddress(target, refs.get(0).getAsInt())) : null;
      Long byteOffset = refs != null && refs.size() >= 3
          ? ctx.integerAt(ctx.refAddress(target, refs.get(2).getAsInt())) : null;
      String dims = "";
      if (len != null && len >= 0) {
        dims = (byteOffset != null && byteOffset > 0)
            ? "[" + len + ", +" + byteOffset + "B]" : "[" + len + "]";
      }
      String summary = "TypedDataView" + dims + patchSuffix;
      String token = meta.stable() ? "TypedDataView_pp_" + Long.toHexString(meta.ppOffset()) : null;
      return meta.build(Kind.TYPED_DATA_VIEW, target, summary, token, "BytesView", "typed_data");
    }

    if (isTypedData(cids, obj, cid)) {
      var scalars = DartObjectFacts.serializedScalars(obj);
      long len = scalars != null && !scalars.isEmpty() ? scalars.get(0).getAsLong() : -1;
      long elemSize = scalars != null && scalars.size() > 1 ? scalars.get(1).getAsLong() : -1;
      Address dataTarget = findFileDataEdge(program, target);
      String dims = len >= 0 && elemSize > 0 ? "[" + len + " x " + elemSize + "B]"
          : (len >= 0 ? "[" + len + "]" : "");
      String token = meta.stable()
          ? "TypedData" + (len >= 0 && elemSize > 0 ? "_" + len + "x" + elemSize + "B" : "")
              + "_pp_" + Long.toHexString(meta.ppOffset()) : null;
      return meta.build(Kind.TYPED_DATA, target, dataTarget, "TypedData" + dims + patchSuffix,
          token, "Bytes", "typed_data", List.of());
    }

    // 8. Dart 3 Record constant & LibraryPrefix
    if (isRecord(cids, obj, cid)) {
      var refs = DartObjectFacts.serializedRefs(obj);
      int count = refs == null ? 0 : refs.size();
      String preview = previewRecordFields(ctx, cids, target, refs);
      String summary = "Record" + (preview.isEmpty() ? "[" + count + "]" : preview) + patchSuffix;
      String token = meta.stable() ? "ConstRecord_" + count + "_pp_" + Long.toHexString(meta.ppOffset()) : null;
      return meta.build(Kind.RECORD, target, summary, token, "Record", "record");
    }

    if (isLibraryPrefix(cids, obj, cid)) {
      String prefixName = null;
      if (obj != null && obj.has("declaration") && obj.get("declaration").isJsonObject()) {
        var decl = obj.getAsJsonObject("declaration");
        if (decl.has("nameRefId")) {
          prefixName = resolveRefString(ctx, target, decl.get("nameRefId").getAsInt());
        }
      }
      String summary = "LibraryPrefix " + (prefixName != null ? previewString(prefixName, 40) : "#" + meta.refId())
          + patchSuffix;
      String token = meta.stable()
          ? boundToken("LibraryPrefix::" + sanitizeId(prefixName != null ? prefixName : "prefix_" + meta.refId()),
              meta.ppOffset()) : null;
      return meta.build(Kind.LIBRARY_PREFIX, target, summary, token, "Prefix", "library_prefix");
    }

    // 9. User / base Instance (including Symbol, Enum, and const Object)
    Address classRec = findInstanceClass(ctx, target);
    boolean isBaseInstance = DartObjectFacts.matchesCid(cids, "instance", cid);
    if (classRec != null || (obj != null && obj.has("instanceSlots")) || isBaseInstance) {
      return describeInstance(ctx, meta, target, obj, classRec, isBaseInstance);
    }

    // 10. Explicit Unknown fallback (never infer semantics from Listing EOL comments)
    String objName = resolved.displayName();
    String fallback = (objName != null ? objName : "TAGGED bits=0x" + Integer.toHexString(meta.bits())
        + " ref #" + meta.refId() + (cid >= 0 ? " (cid=" + cid + ")" : "")) + patchSuffix;
    return meta.buildUnknown(target, fallback);
  }

  private static SlotInfo buildStringInfo(SlotMeta meta, Address targetRecord,
      Address filePayload, String text) {
    String problem = stringLiteralProblem(text);
    String liftable = (meta.stable() && problem == null && (filePayload != null || text.isEmpty()))
        ? text : null;
    String summary = "String " + previewString(text, 80) + meta.patchSuffix();
    Address fileTarget = text.isEmpty() ? null : filePayload;
    return new SlotInfo(meta.record(), meta.model(), meta.poolRef(), meta.index(), meta.ppOffset(),
        meta.entryKind(), meta.stable(), meta.patchable(), 0L, meta.refId(), targetRecord, fileTarget,
        Kind.STRING, summary, null, liftable, problem, "String", "string", List.of());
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

  private static SlotInfo describeInstance(DartObjectFacts ctx, SlotMeta meta, Address target,
      JsonObject obj, Address classRec, boolean isBaseObjectInstance) {
    String patchSuffix = meta.patchSuffix();
    String fullClass = classRec != null ? ctx.declarationName(classRec, "Class ") : null;
    if (fullClass == null && isBaseObjectInstance) fullClass = "SDK::core::Object";
    String shortClass = fullClass == null ? "Instance" : stripPrivateKeys(shortDartName(fullClass, 1));
    boolean immutable = isBaseObjectInstance
        || (obj != null && obj.has("immutable") && obj.get("immutable").getAsBoolean());
    String prefix = immutable ? "const " : "";
    var classes = singleClass(buildClassRef(ctx, classRec));

    if (fullClass != null && (fullClass.equals("SDK::_internal::Symbol")
        || fullClass.endsWith("::Symbol"))) {
      String symText = firstSlotString(ctx, target, obj);
      if (symText != null) {
        String summary = "Symbol(" + previewString(symText, 48) + ")" + patchSuffix;
        String token = meta.stable() ? formatSymbolToken(symText, meta.ppOffset()) : null;
        return meta.build(Kind.SYMBOL, target, null, summary, token, "Symbol", "symbol", classes);
      }
    }

    String enumName = findEnumName(ctx, classRec, target, obj);
    if (enumName != null && !enumName.isEmpty()) {
      String summary = prefix + shortClass + "." + enumName + patchSuffix;
      String token = meta.stable()
          ? boundToken("const_" + sanitizeId(shortClass) + "_" + sanitizeId(enumName), meta.ppOffset()) : null;
      return meta.build(Kind.CONST_INSTANCE, target, null, summary, token, "Const", "const", classes);
    }

    int slotCount = (obj != null && obj.has("instanceSlots") && obj.get("instanceSlots").isJsonArray())
        ? obj.getAsJsonArray("instanceSlots").size() : 0;
    String summary = prefix + (fullClass != null ? shortClass : "Instance")
        + (slotCount > 0 ? " {" + slotCount + " fields}" : "") + patchSuffix;
    String token = null;
    if (meta.stable()) {
      String base = "const_" + sanitizeId(shortClass);
      token = (slotCount == 0 && "Object".equals(shortClass))
          ? base : boundToken(base + "_pp_" + Long.toHexString(meta.ppOffset()), meta.ppOffset());
    }
    return meta.build(Kind.CONST_INSTANCE, target, null, summary, token, "Const", "const", classes);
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

  private static String firstSlotString(DartObjectFacts ctx, Address target, JsonObject obj) {
    if (obj == null || !obj.has("instanceSlots") || !obj.get("instanceSlots").isJsonArray()) return null;
    for (var elem : obj.getAsJsonArray("instanceSlots")) {
      if (!elem.isJsonObject()) continue;
      var slot = elem.getAsJsonObject();
      int ref = slot.has("targetRef") ? slot.get("targetRef").getAsInt() : -1;
      if (ref <= 0) continue;
      String s = resolveRefString(ctx, target, ref);
      if (s != null) return s;
    }
    return null;
  }

  private static String findEnumName(DartObjectFacts ctx, Address classRec, Address target, JsonObject obj) {
    if (classRec == null || obj == null || !obj.has("instanceSlots")
        || !obj.get("instanceSlots").isJsonArray()) return null;
    JsonObject clsObj = ctx.jsonAt(classRec);
    if (clsObj == null || !clsObj.has("layout") || !clsObj.get("layout").isJsonObject()) return null;
    String typePath = DartObjectFacts.str(clsObj.getAsJsonObject("layout"), "typePath");
    if (typePath == null) return null;
    var dt = ctx.program().getDataTypeManager().getDataType(typePath);
    if (!(dt instanceof Structure struct)) return null;
    for (var elem : obj.getAsJsonArray("instanceSlots")) {
      if (!elem.isJsonObject()) continue;
      var slot = elem.getAsJsonObject();
      int ref = slot.has("targetRef") ? slot.get("targetRef").getAsInt() : -1;
      if (ref <= 0 || !slot.has("byteOffset")) continue;
      int offset = slot.get("byteOffset").getAsInt();
      var comp = struct.getComponentAt(offset);
      if (comp != null && isEnumNameField(comp.getFieldName(), offset)) {
        return resolveRefString(ctx, target, ref);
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
    var ctx = DartObjectFacts.open(program);
    if (ctx == null || address == null) return null;
    Address target = unwrapInstanceTarget(ctx, address);
    if (target == null) return null;
    Address classRec = findInstanceClass(ctx, target);
    return classRec == null ? null : buildClassRef(ctx, classRec);
  }

  /** Decode fields of a serialized Dart Instance (or a PP slot pointing to one)
   * using the class's published /Dart/L2/.../CID_* layout names.
   */
  public static List<FieldValue> decodedInstanceFields(Program program, Address address) {
    var ctx = DartObjectFacts.open(program);
    if (ctx == null || address == null) return List.of();
    Address target = unwrapInstanceTarget(ctx, address);
    if (target == null) return List.of();
    JsonObject obj = ctx.jsonAt(target);
    if (obj == null || !obj.has("instanceSlots") || !obj.get("instanceSlots").isJsonArray()) {
      return List.of();
    }
    Address classRec = findInstanceClass(ctx, target);
    Structure struct = null;
    if (classRec != null) {
      ClassRef cls = buildClassRef(ctx, classRec);
      if (cls != null && cls.typePath() != null) {
        var dt = program.getDataTypeManager().getDataType(cls.typePath());
        if (dt instanceof Structure s) struct = s;
      }
    }
    var cids = ctx.cidsFor(target);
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
        Address refAddr = ctx.refAddress(target, ref);
        String val = describeValueRef(ctx, cids, refAddr, 0);
        result.add(new FieldValue(offset, fieldName, val, refAddr));
      } else {
        result.add(new FieldValue(offset, fieldName, "0", null));
      }
    }
    return List.copyOf(result);
  }

  private static Address unwrapInstanceTarget(DartObjectFacts ctx, Address address) {
    Address candidate = address;
    Address record = locateSlotRecord(ctx, address);
    if (record != null) {
      SlotInfo slot = describeSlotRecord(ctx, record);
      if (slot != null && slot.targetRecord() != null) candidate = slot.targetRecord();
    }
    var resolved = ctx.resolve(candidate);
    if (resolved == null || resolved.json() == null || !resolved.json().has("instanceSlots")) {
      return null;
    }
    return resolved.address();
  }

  private static String describeValueRef(DartObjectFacts ctx, Map<String, Integer> cids,
      Address addr, int depth) {
    if (addr == null) return "unresolved";
    var resolved = ctx.resolve(addr);
    addr = resolved.address();
    JsonObject obj = resolved.json();
    cids = resolved.cids().isEmpty() ? cids : resolved.cids();

    String baseRole = ctx.baseRole(resolved);
    if (baseRole != null) return baseRole;
    if (obj != null && ("String".equals(DartObjectFacts.str(obj, "kind")) || obj.has("inheritedString"))) {
      String text = readObjectString(ctx, obj);
      if (text != null) return previewString(text, 64);
    }
    if (obj != null && obj.has("integer") && obj.get("integer").isJsonPrimitive()) {
      long v = obj.get("integer").getAsLong();
      return v + " (0x" + Long.toHexString(v) + ")";
    }
    int cid = resolved.cid();
    if (DartObjectFacts.matchesCid(cids, "double", cid) || (obj != null && obj.has("doubleBits"))) {
      return extractDoubleValue(obj);
    }
    if (obj != null && (obj.has("type") || obj.has("typeClassRef"))) {
      return "Type<" + formatType(ctx, addr, obj, cids, 0, new HashSet<>()) + ">";
    }
    if (isTypeArguments(ctx, cids, addr, obj, cid)) {
      return "TypeArgs" + formatTypeArguments(ctx, addr, obj, cids, 0, new HashSet<>());
    }
    if (isImmutableArray(cids, cid)) {
      int len = listLength(obj);
      String prev = previewListElements(ctx, cids, addr, obj, len);
      return "ImmutableList[" + len + "]" + (prev.isEmpty() ? "" : " " + prev);
    }
    if (isMutableArray(ctx, cids, addr, obj, cid)) {
      int len = listLength(obj);
      String prev = previewListElements(ctx, cids, addr, obj, len);
      return "Array[" + len + "]" + (prev.isEmpty() ? "" : " " + prev);
    }
    if (isConstMap(ctx, cids, addr, obj, cid)) {
      int pairs = constMapPairCount(ctx, addr, obj);
      return "ConstMap" + constCollectionTypeArgs(ctx, cids, addr, obj)
          + (pairs >= 0 ? "[" + pairs + "]" : "");
    }
    if (depth < 2) {
      Address clsRec = findInstanceClass(ctx, addr);
      if (clsRec != null) {
        String clsName = ctx.declarationName(clsRec, "Class ");
        String shortCls = clsName == null ? "Instance" : stripPrivateKeys(shortDartName(clsName, 1));
        if (clsName != null && (clsName.equals("SDK::_internal::Symbol") || clsName.endsWith("::Symbol"))) {
          String sym = firstSlotString(ctx, addr, obj);
          if (sym != null) return "Symbol(" + previewString(sym, 40) + ")";
        }
        String enumVal = findEnumName(ctx, clsRec, addr, obj);
        if (enumVal != null && !enumVal.isEmpty()) return shortCls + "." + enumVal;
        return "const " + shortCls;
      }
    }
    if (resolved.displayName() != null) return resolved.displayName();
    return DartObjectGraph.describe(ctx.program(), addr);
  }

  private static List<ClassRef> singleClass(ClassRef ref) {
    return ref == null ? List.of() : List.of(ref);
  }

  private static ClassRef buildClassRef(DartObjectFacts ctx, Address classRec) {
    if (classRec == null) return null;
    var resolved = ctx.resolve(classRec);
    Address addr = resolved.address();
    String qualified = ctx.declarationName(addr, "Class ");
    String typePath = null;
    JsonObject obj = resolved.json();
    if (obj != null && obj.has("layout") && obj.get("layout").isJsonObject()) {
      String candidate = DartObjectFacts.str(obj.getAsJsonObject("layout"), "typePath");
      if (candidate != null
          && ctx.program().getDataTypeManager().getDataType(candidate) instanceof Structure) {
        typePath = candidate;
      }
    }
    if (qualified == null && typePath == null) return null;
    return new ClassRef(addr, qualified, typePath);
  }

  private static ClassRef resolveOwnerClass(DartObjectFacts ctx, Address target, JsonObject obj, int depth) {
    if (target == null || obj == null || depth > 4) return null;
    int ownerRef = DartObjectFacts.ownerRefId(obj);
    if (ownerRef <= 0) return null;
    Address ownerAddr = ctx.refAddress(target, ownerRef);
    if (ownerAddr == null) return null;
    var owner = ctx.resolve(ownerAddr);
    if (ctx.isClass(owner)) return buildClassRef(ctx, owner.address());
    return resolveOwnerClass(ctx, owner.address(), owner.json(), depth + 1);
  }

  private static void collectTypeClasses(DartObjectFacts ctx, Address addr, JsonObject obj,
      Map<String, Integer> cids, int depth, Set<Address> seen, Map<Address, ClassRef> out) {
    if (addr == null || obj == null || depth > MAX_TYPE_DEPTH || !seen.add(addr)) return;
    if (obj.has("typeClassRef")) {
      int clsRef = obj.get("typeClassRef").getAsInt();
      ClassRef ref = buildClassRef(ctx, ctx.refAddress(addr, clsRef));
      if (ref != null && ref.classRecord() != null) out.putIfAbsent(ref.classRecord(), ref);
      if (obj.has("type") && obj.get("type").isJsonObject()) {
        var t = obj.getAsJsonObject("type");
        if (t.has("refs") && t.get("refs").isJsonArray()) {
          var refs = t.getAsJsonArray("refs");
          if (refs.size() >= 3) {
            int taRef = refs.get(2).getAsInt();
            if (taRef > 1) {
              Address taAddr = ctx.refAddress(addr, taRef);
              JsonObject taObj = ctx.jsonAt(taAddr);
              if (taAddr != null && isTypeArguments(ctx, cids, taAddr, taObj, DartObjectFacts.serializedCid(taObj))) {
                collectTypeArgumentClasses(ctx, taAddr, taObj, cids, depth + 1, seen, out);
              }
            }
          }
        }
      }
    }
  }

  private static void collectTypeArgumentClasses(DartObjectFacts ctx, Address addr, JsonObject obj,
      Map<String, Integer> cids, int depth, Set<Address> seen, Map<Address, ClassRef> out) {
    if (addr == null || obj == null || depth > MAX_TYPE_DEPTH || !seen.add(addr)) return;
    var refs = DartObjectFacts.serializedRefs(obj);
    if (refs == null || refs.size() <= 1) return;
    int shown = Math.min(refs.size() - 1, 12);
    for (int i = 0; i < shown; i++) {
      Address elem = ctx.refAddress(addr, refs.get(i + 1).getAsInt());
      if (elem == null) continue;
      var resolved = ctx.resolve(elem);
      collectTypeClasses(ctx, resolved.address(), resolved.json(), cids, depth + 1, new HashSet<>(seen), out);
    }
  }

  private static List<ClassRef> constCollectionClasses(DartObjectFacts ctx, Map<String, Integer> cids,
      Address target, JsonObject obj) {
    var refs = DartObjectFacts.serializedRefs(obj);
    if (refs == null || refs.isEmpty()) return List.of();
    int r0 = refs.get(0).getAsInt();
    if (r0 <= 1) return List.of();
    Address ta = ctx.refAddress(target, r0);
    if (ta == null) return List.of();
    JsonObject taObj = ctx.jsonAt(ta);
    if (!isTypeArguments(ctx, cids, ta, taObj, DartObjectFacts.serializedCid(taObj))) return List.of();
    var collected = new LinkedHashMap<Address, ClassRef>();
    collectTypeArgumentClasses(ctx, ta, taObj, cids, 0, new HashSet<>(), collected);
    return List.copyOf(collected.values());
  }

  private static Address findInstanceClass(DartObjectFacts ctx, Address target) {
    for (var edge : DartObjectGraph.from(ctx.program(), target)) {
      if (edge.getReferenceType() != RefType.DATA) continue;
      Address to = edge.getToAddress();
      var candidate = ctx.resolve(to);
      if (ctx.isClass(candidate)) return to;
    }
    return null;
  }

  private static String formatType(DartObjectFacts ctx, Address addr, JsonObject obj,
      Map<String, Integer> cids, int depth, Set<Address> seen) {
    if (depth > MAX_TYPE_DEPTH || !seen.add(addr)) return "…";
    if (obj == null) {
      String role = ctx.baseRole(ctx.resolve(addr));
      return role != null ? role : "?";
    }
    if (obj.has("typeClassRef")) {
      int clsRef = obj.get("typeClassRef").getAsInt();
      Address clsAddr = ctx.refAddress(addr, clsRef);
      String clsName = clsAddr == null ? null : ctx.declarationName(clsAddr, "Class ");
      String shortCls = clsName == null ? "Class#" + clsRef : stripPrivateKeys(shortDartName(clsName, 1));
      String typeArgs = "";
      if (obj.has("type") && obj.get("type").isJsonObject()) {
        var t = obj.getAsJsonObject("type");
        if (t.has("refs") && t.get("refs").isJsonArray()) {
          var refs = t.getAsJsonArray("refs");
          if (refs.size() >= 3) {
            int taRef = refs.get(2).getAsInt();
            if (taRef > 1) {
              Address taAddr = ctx.refAddress(addr, taRef);
              if (taAddr != null) {
                JsonObject taObj = ctx.jsonAt(taAddr);
                if (isTypeArguments(ctx, cids, taAddr, taObj, DartObjectFacts.serializedCid(taObj))) {
                  typeArgs = formatTypeArguments(ctx, taAddr, taObj, cids, depth + 1, seen);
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
    int cid = DartObjectFacts.serializedCid(obj);
    if (isTypeParameter(ctx, cids, addr, obj, cid)) return "T";
    if (DartObjectFacts.matchesCid(cids, "recordType", cid)) return "Record";
    return "?";
  }

  private static String formatTypeArguments(DartObjectFacts ctx, Address addr, JsonObject obj,
      Map<String, Integer> cids, int depth, Set<Address> seen) {
    if (depth > MAX_TYPE_DEPTH || !seen.add(addr)) return "<…>";
    var refs = DartObjectFacts.serializedRefs(obj);
    if (refs == null || refs.size() <= 1) return "<>";
    int count = refs.size() - 1;
    int shown = Math.min(count, MAX_TYPE_ARGS);
    var parts = new ArrayList<String>(shown);
    for (int i = 0; i < shown; i++) {
      Address elem = ctx.refAddress(addr, refs.get(i + 1).getAsInt());
      JsonObject elemObj = ctx.jsonAt(elem);
      parts.add(elem == null ? "?" : formatType(ctx, elem, elemObj, cids, depth + 1, new HashSet<>(seen)));
    }
    if (count > shown) parts.add("…+" + (count - shown));
    return "<" + String.join(",", parts) + ">";
  }

  private static String formatFieldName(DartObjectFacts ctx, Address target, JsonObject obj) {
    String fieldName = ctx.declarationName(target, "Field ");
    if (fieldName == null) fieldName = "field";
    String ownerName = null;
    int ownerRef = DartObjectFacts.ownerRefId(obj);
    if (ownerRef > 0) {
      Address ownerAddr = ctx.refAddress(target, ownerRef);
      if (ownerAddr != null) {
        var owner = ctx.resolve(ownerAddr);
        if (ctx.isClass(owner)) {
          ownerName = shortDartName(ctx.declarationName(owner.address(), "Class "), 1);
        } else if (ctx.isLibrary(owner)) {
          ownerName = shortDartName(ctx.declarationName(owner.address(), "Library "), 1);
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

  private static String formatFunctionName(DartObjectFacts ctx, Address target, JsonObject obj,
      Address fnAddr) {
    if (fnAddr != null) {
      var fn = ctx.program().getFunctionManager().getFunctionAt(fnAddr);
      if (fn != null) return fn.getName(true);
    }
    String fnName = ctx.declarationName(target, "Function ");
    if (fnName == null) fnName = "fn";
    int ownerRef = DartObjectFacts.ownerRefId(obj);
    if (ownerRef > 0) {
      Address ownerAddr = ctx.refAddress(target, ownerRef);
      if (ownerAddr != null) {
        var owner = ctx.resolve(ownerAddr);
        String name = ctx.isClass(owner) ? ctx.declarationName(owner.address(), "Class ")
            : ctx.isLibrary(owner) ? ctx.declarationName(owner.address(), "Library ")
                : ctx.declarationName(owner.address(), "Function ");
        if (name != null && !name.isEmpty()) return shortDartName(name, 1) + "::" + fnName;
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

  private static Address findClosureFunction(DartObjectFacts ctx, Map<String, Integer> cids,
      Address target, JsonObject obj, int cid) {
    boolean knownClosure = DartObjectFacts.matchesCid(cids, "closure", cid);
    if (!knownClosure && (obj == null || obj.has("declaration") || obj.has("kind")
        || obj.has("instanceSlots"))) {
      return null;
    }
    var refs = DartObjectFacts.serializedRefs(obj);
    if (refs == null || refs.size() < 4 || refs.size() > 7) return null;
    for (int i = 0; i < refs.size(); i++) {
      int r = refs.get(i).getAsInt();
      if (r <= 1) continue;
      Address a = ctx.refAddress(target, r);
      if (a != null && ctx.isFunction(ctx.resolve(a))) return a;
    }
    return null;
  }

  private static boolean isTypeArguments(DartObjectFacts ctx, Map<String, Integer> cids,
      Address target, JsonObject obj, int cid) {
    if (DartObjectFacts.matchesCid(cids, "typeArguments", cid)) return true;
    var refs = DartObjectFacts.serializedRefs(obj);
    if (refs == null || refs.isEmpty()) return false;
    Address first = ctx.refAddress(target, refs.get(0).getAsInt());
    return first != null && "empty_instantiations_cache_array".equals(ctx.baseRole(ctx.resolve(first)));
  }

  private static boolean isSubtypeTestCache(DartObjectFacts ctx, Map<String, Integer> cids,
      Address target, JsonObject obj, int cid) {
    if (DartObjectFacts.matchesCid(cids, "subtypeTestCache", cid)) return true;
    var refs = DartObjectFacts.serializedRefs(obj);
    if (refs == null || refs.isEmpty()) return false;
    Address first = ctx.refAddress(target, refs.get(0).getAsInt());
    return first != null && "empty_subtype_test_cache_array".equals(ctx.baseRole(ctx.resolve(first)));
  }

  private static boolean isTypeParameter(DartObjectFacts ctx, Map<String, Integer> cids,
      Address target, JsonObject obj, int cid) {
    if (DartObjectFacts.matchesCid(cids, "typeParameter", cid)) return true;
    if (obj == null || !obj.has("serialized") || obj.has("kind") || obj.has("type")
        || obj.has("signature") || obj.has("declaration") || obj.has("instanceSlots")) return false;
    var refs = DartObjectFacts.serializedRefs(obj);
    var scalars = DartObjectFacts.serializedScalars(obj);
    if (refs == null || scalars == null || refs.size() != 3 || scalars.size() != 3) return false;
    Address ref1 = ctx.refAddress(target, refs.get(1).getAsInt());
    JsonObject r1 = ctx.jsonAt(ref1);
    return r1 != null && r1.has("integer");
  }

  private static boolean isConstMap(DartObjectFacts ctx, Map<String, Integer> cids,
      Address target, JsonObject obj, int cid) {
    if (DartObjectFacts.matchesCid(cids, "constMap", cid)) return true;
    if (obj == null || obj.has("kind") || obj.has("instanceSlots") || obj.has("declaration")) return false;
    var refs = DartObjectFacts.serializedRefs(obj);
    var scalars = DartObjectFacts.serializedScalars(obj);
    if (refs == null || refs.size() != 5 || (scalars != null && !scalars.isEmpty())) return false;
    Address ta = ctx.refAddress(target, refs.get(0).getAsInt());
    Address arr = ctx.refAddress(target, refs.get(2).getAsInt());
    if (ta == null || arr == null) return false;
    JsonObject taObj = ctx.jsonAt(ta);
    JsonObject arrObj = ctx.jsonAt(arr);
    return isTypeArguments(ctx, cids, ta, taObj, DartObjectFacts.serializedCid(taObj))
        && (isImmutableArray(cids, DartObjectFacts.serializedCid(arrObj))
            || isMutableArray(ctx, cids, arr, arrObj, DartObjectFacts.serializedCid(arrObj)));
  }

  private static int constMapPairCount(DartObjectFacts ctx, Address target, JsonObject obj) {
    var refs = DartObjectFacts.serializedRefs(obj);
    if (refs == null || refs.size() < 3) return -1;
    Address arr = ctx.refAddress(target, refs.get(2).getAsInt());
    if (arr == null) return -1;
    int len = listLength(ctx.jsonAt(arr));
    return len >= 0 ? len / 2 : -1;
  }

  private static String constCollectionTypeArgs(DartObjectFacts ctx, Map<String, Integer> cids,
      Address target, JsonObject obj) {
    var refs = DartObjectFacts.serializedRefs(obj);
    if (refs == null || refs.isEmpty()) return "";
    int r0 = refs.get(0).getAsInt();
    if (r0 <= 1) return "";
    Address ta = ctx.refAddress(target, r0);
    if (ta == null) return "";
    JsonObject taObj = ctx.jsonAt(ta);
    if (!isTypeArguments(ctx, cids, ta, taObj, DartObjectFacts.serializedCid(taObj))) return "";
    return formatTypeArguments(ctx, ta, taObj, cids, 0, new HashSet<>());
  }

  private static boolean isImmutableArray(Map<String, Integer> cids, int cid) {
    return DartObjectFacts.matchesCid(cids, "immutableArray", cid);
  }

  private static boolean isMutableArray(DartObjectFacts ctx, Map<String, Integer> cids,
      Address target, JsonObject obj, int cid) {
    if (DartObjectFacts.matchesCid(cids, "array", cid)) return true;
    // Legacy pre-CID-table structural fallback: never claim immutability without kImmutableArrayCid.
    if (!cids.isEmpty()) return false;
    if (obj == null || obj.has("kind") || obj.has("instanceSlots") || obj.has("declaration")
        || obj.has("type") || obj.has("signature")) return false;
    var refs = DartObjectFacts.serializedRefs(obj);
    var scalars = DartObjectFacts.serializedScalars(obj);
    if (refs == null || scalars == null || scalars.size() != 2 || scalars.get(1).getAsLong() != -1L) {
      return false;
    }
    long len = scalars.get(0).getAsLong();
    if (len < 0 || refs.size() != len + 1) return false;
    Address r0 = ctx.refAddress(target, refs.get(0).getAsInt());
    if (r0 == null) return false;
    if ("null".equals(ctx.baseRole(ctx.resolve(r0)))) return true;
    JsonObject r0Obj = ctx.jsonAt(r0);
    return isTypeArguments(ctx, cids, r0, r0Obj, DartObjectFacts.serializedCid(r0Obj));
  }

  private static int listLength(JsonObject obj) {
    var scalars = DartObjectFacts.serializedScalars(obj);
    if (scalars != null && !scalars.isEmpty()) {
      long len = scalars.get(0).getAsLong();
      if (len >= 0 && len <= Integer.MAX_VALUE) return (int) len;
    }
    var refs = DartObjectFacts.serializedRefs(obj);
    return refs != null && refs.size() > 0 ? refs.size() - 1 : 0;
  }

  private static String previewListElements(DartObjectFacts ctx, Map<String, Integer> cids,
      Address target, JsonObject obj, int len) {
    var refs = DartObjectFacts.serializedRefs(obj);
    if (refs == null || len <= 0 || refs.size() <= 1) return "";
    int shown = Math.min(len, 3);
    var items = new ArrayList<String>(shown);
    for (int i = 0; i < shown && i + 1 < refs.size(); i++) {
      int r = refs.get(i + 1).getAsInt();
      String s = resolveRefString(ctx, target, r);
      if (s != null) {
        items.add(previewString(s, 20));
        continue;
      }
      Address a = ctx.refAddress(target, r);
      if (a == null) return "";
      var elem = ctx.resolve(a);
      String role = ctx.baseRole(elem);
      if (role != null) {
        items.add(role);
        continue;
      }
      JsonObject eo = elem.json();
      if (eo != null && eo.has("integer")) {
        items.add(String.valueOf(eo.get("integer").getAsLong()));
      } else if (eo != null && eo.has("typeClassRef")) {
        items.add(formatType(ctx, elem.address(), eo, cids, 1, new HashSet<>()));
      } else {
        return "";
      }
    }
    if (len > shown) items.add("…");
    return "[" + String.join(", ", items) + "]";
  }

  private static String extractDoubleValue(JsonObject obj) {
    Long bits = DartObjectFacts.doubleBits(obj);
    return bits != null ? formatDouble(Double.longBitsToDouble(bits)) : "?";
  }

  private static String formatImmediateDoubleHint(long imm) {
    int exp = (int) ((imm >>> 52) & 0x7ffL);
    if (exp < 0x380 || exp > 0x47f) return null;
    double d = Double.longBitsToDouble(imm);
    return Double.isFinite(d) ? formatDouble(d) : null;
  }

  private static String formatDouble(double d) {
    if (d == 0.0) return Double.doubleToRawLongBits(d) < 0 ? "-0.0" : "0.0";
    return Double.toString(d);
  }

  private static boolean isTypedDataView(Map<String, Integer> cids, int cid) {
    if (DartObjectFacts.matchesCid(cids, "typedDataView", cid)) return true;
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
    if (DartObjectFacts.matchesCid(cids, "typedData", cid)
        || DartObjectFacts.matchesCid(cids, "externalTypedData", cid)) {
      return true;
    }
    Integer start = cids.get("typedDataInt8ArrayCid");
    Integer end = cids.get("byteDataViewCid");
    Integer stride = cids.get("typedDataCidStride");
    if (start != null && end != null && stride != null && start > 0 && end > start && stride > 0) {
      if (cid >= start && cid < end) {
        int lane = (cid - start) % stride;
        return lane == 0 || lane == 2;
      }
      return false;
    }
    if (obj == null || !obj.has("serialized") || !obj.get("serialized").isJsonObject()
        || obj.has("kind") || obj.has("instanceSlots") || obj.has("declaration")) return false;
    var ser = obj.getAsJsonObject("serialized");
    int dataOffset = ser.has("dataOffset") ? ser.get("dataOffset").getAsInt() : -1;
    int dataLength = ser.has("dataLength") ? ser.get("dataLength").getAsInt() : 0;
    var refs = DartObjectFacts.serializedRefs(obj);
    var scalars = DartObjectFacts.serializedScalars(obj);
    if (dataOffset < 0 || dataLength <= 0 || (refs != null && !refs.isEmpty())
        || scalars == null || scalars.size() < 2) return false;
    long len = scalars.get(0).getAsLong();
    long elemSize = scalars.get(1).getAsLong();
    return len > 0 && elemSize > 0 && len * elemSize == dataLength;
  }

  private static boolean isRecord(Map<String, Integer> cids, JsonObject obj, int cid) {
    if (DartObjectFacts.matchesCid(cids, "record", cid)) return true;
    if (obj == null || obj.has("kind") || obj.has("instanceSlots") || obj.has("declaration")
        || obj.has("type") || obj.has("signature") || obj.has("integer")) return false;
    var refs = DartObjectFacts.serializedRefs(obj);
    var scalars = DartObjectFacts.serializedScalars(obj);
    if (refs == null || refs.isEmpty() || scalars == null || scalars.size() != 1) return false;
    long shape = scalars.get(0).getAsLong();
    return shape > 0 && (shape & 0xffffL) == refs.size();
  }

  private static boolean isLibraryPrefix(Map<String, Integer> cids, JsonObject obj, int cid) {
    if (DartObjectFacts.matchesCid(cids, "libraryPrefix", cid)) return true;
    if (obj == null || !obj.has("declaration") || !obj.get("declaration").isJsonObject()
        || obj.has("kind") || obj.has("functionInfo") || obj.has("callSite")) return false;
    var decl = obj.getAsJsonObject("declaration");
    int nameRef = decl.has("nameRefId") ? decl.get("nameRefId").getAsInt() : -1;
    int ownerRef = decl.has("ownerRefId") ? decl.get("ownerRefId").getAsInt() : -1;
    int sigRef = decl.has("signatureRefId") ? decl.get("signatureRefId").getAsInt() : -1;
    var refs = DartObjectFacts.serializedRefs(obj);
    var scalars = DartObjectFacts.serializedScalars(obj);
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

  private static String previewRecordFields(DartObjectFacts ctx, Map<String, Integer> cids,
      Address target, JsonArray refs) {
    if (refs == null || refs.isEmpty()) return "()";
    int shown = Math.min(refs.size(), 3);
    var items = new ArrayList<String>(shown);
    for (int i = 0; i < shown; i++) {
      items.add(describeValueRef(ctx, cids, ctx.refAddress(target, refs.get(i).getAsInt()), 1));
    }
    if (refs.size() > shown) items.add("…");
    return "(" + String.join(", ", items) + ")";
  }

  private static String resolveRefString(DartObjectFacts ctx, Address sibling, int refId) {
    Address a = ctx.refAddress(sibling, refId);
    if (a == null) return null;
    JsonObject obj = ctx.jsonAt(a);
    return obj == null ? null : readObjectString(ctx, obj);
  }

  private static String readObjectString(DartObjectFacts ctx, JsonObject obj) {
    if (obj.has("payload")) {
      Address payload = ctx.program().getAddressFactory().getAddress(DartObjectFacts.str(obj, "payload"));
      if (payload != null) {
        String s = readFileString(ctx.program(), payload);
        if (s != null) return s;
      }
    }
    if (obj.has("length") && obj.get("length").isJsonPrimitive() && obj.get("length").getAsInt() == 0
        && "String".equals(DartObjectFacts.str(obj, "kind"))) {
      return "";
    }
    if (obj.has("inheritedString") && obj.get("inheritedString").isJsonObject()) {
      return DartObjectFacts.str(obj.getAsJsonObject("inheritedString"), "value");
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
}
