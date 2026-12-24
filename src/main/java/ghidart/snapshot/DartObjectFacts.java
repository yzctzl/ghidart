package ghidart.snapshot;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.util.StringPropertyMap;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Single task-local accessor for persisted L2 object facts, CID tables, and
 * declaration names stored in Ghidra's {@link DartObjectGraph} property maps.
 *
 * <p>Eliminates per-slot JSON reparsing of scope CID tables and centralizes
 * schema keys, inheritance traversal, and backward-compatible fallbacks so
 * consumers never inspect raw property names or display-name prefixes directly.
 */
public final class DartObjectFacts {
  public int classIdBits() { return DartSnapshotAnalyzer.classIdBits(program); }

  private final Program program;
  private final StringPropertyMap facts;
  private final StringPropertyMap names;
  private final Map<String, Map<String, Integer>> cidsByScope = new HashMap<>();

  /** Resolved object record after following VM/loading-unit inheritance if needed. */
  public record ResolvedObject(
      Address address,
      JsonObject json,
      String displayName,
      int cid,
      Map<String, Integer> cids) {}

  /** Persisted static field fact used to build /Dart/DartStaticFieldTable. */
  public record StaticFieldFact(
      int id,
      boolean shared,
      String fieldName,
      String fullOwner,
      String shortOwner) {}

  private DartObjectFacts(Program program, StringPropertyMap facts, StringPropertyMap names) {
    this.program = program;
    this.facts = facts;
    this.names = names;
  }

  /** Open a task-local reader over the program's L2 object properties, or {@code null} if absent. */
  public static DartObjectFacts open(Program program) {
    if (program == null) return null;
    var manager = program.getUsrPropertyManager();
    var facts = manager.getStringPropertyMap(DartObjectGraph.FACTS);
    if (facts == null) return null;
    var names = manager.getStringPropertyMap(DartObjectGraph.NAMES);
    return new DartObjectFacts(program, facts, names);
  }

  public Program program() {
    return program;
  }

  public boolean hasPoolRef(Address address) {
    if (address == null) return false;
    String raw = facts.getString(address);
    if (raw == null || !raw.contains("\"poolRef\"")) return false;
    JsonObject obj = parseObject(raw);
    return obj != null && obj.has("poolRef");
  }

  public JsonObject jsonAt(Address address) {
    if (address == null) return null;
    return parseObject(facts.getString(address));
  }

  public String rawFacts(Address address) {
    return address == null ? null : facts.getString(address);
  }

  public String rawName(Address address) {
    return address == null || names == null ? null : names.getString(address);
  }

  /** Load and cache the persisted structural CID table for the scope owning {@code record}. */
  public Map<String, Integer> cidsFor(Address record) {
    if (record == null) return Map.of();
    var block = program.getMemory().getBlock(record);
    if (block == null || !block.getName().startsWith("DartObjects_")) return Map.of();
    String scope = block.getName().substring("DartObjects_".length());
    return cidsByScope.computeIfAbsent(scope, this::loadScopeCids);
  }

  private Map<String, Integer> loadScopeCids(String scope) {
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
      return Map.copyOf(map);
    } catch (RuntimeException e) {
      return Map.of();
    }
  }

  /** Resolve a serialized identity, following VM inheritance when the local slot is a base ref. */
  public ResolvedObject resolve(Address target) {
    if (target == null) return null;
    Address addr = target;
    JsonObject obj = jsonAt(addr);
    String name = rawName(addr);
    if (obj == null && name == null) {
      Address inherited = followInherited(addr);
      if (inherited != null) {
        addr = inherited;
        obj = jsonAt(addr);
        name = rawName(addr);
      }
    }
    return new ResolvedObject(addr, obj, name, serializedCid(obj), cidsFor(addr));
  }

  public Address refAddress(Address sibling, int refId) {
    if (sibling == null || refId <= 0) return null;
    var block = program.getMemory().getBlock(sibling);
    if (block == null) return null;
    return block.getStart().add((long) refId * 8L);
  }

  public Address followInherited(Address identity) {
    if (identity == null) return null;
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

  /** Canonical BaseObject role (e.g. "null", "true", "empty_array"), preferring structured facts. */
  public String baseRole(ResolvedObject target) {
    if (target == null) return null;
    JsonObject obj = target.json();
    String structured = str(obj, "baseRole");
    if (structured != null && !structured.isEmpty()) return structured;
    // Read-only fallback for pre-v7 DBs where baseRole was not yet persisted in FACTS.
    boolean hasStructuredType = obj != null && (obj.has("kind") || obj.has("declaration")
        || obj.has("type") || obj.has("typeClassRef") || obj.has("signature")
        || obj.has("integer") || obj.has("doubleBits") || obj.has("instanceSlots"));
    if (!hasStructuredType && target.displayName() != null
        && target.displayName().startsWith("BaseObjects::")) {
      return target.displayName().substring("BaseObjects::".length());
    }
    return null;
  }

  public boolean isCode(ResolvedObject target) {
    if (target == null) return false;
    if ("Code".equals(str(target.json(), "kind"))) return true;
    return target.json() == null && target.displayName() != null
        && target.displayName().startsWith("Code ");
  }

  public boolean isField(ResolvedObject target) {
    if (target == null) return false;
    if ("Field".equals(str(target.json(), "kind"))) return true;
    return target.json() == null && target.displayName() != null
        && target.displayName().startsWith("Field ");
  }

  public boolean isClass(ResolvedObject target) {
    if (target == null) return false;
    if ("Class".equals(str(target.json(), "kind"))) return true;
    return target.json() == null && target.displayName() != null
        && target.displayName().startsWith("Class ");
  }

  public boolean isFunction(ResolvedObject target) {
    if (target == null) return false;
    JsonObject obj = target.json();
    if (obj != null && ("Function".equals(str(obj, "kind")) || obj.has("functionInfo"))) {
      return true;
    }
    return obj == null && target.displayName() != null
        && target.displayName().startsWith("Function ");
  }

  public boolean isLibrary(ResolvedObject target) {
    if (target == null) return false;
    if ("Library".equals(str(target.json(), "kind"))) return true;
    return target.displayName() != null && target.displayName().startsWith("Library ");
  }

  /** Clean display name for a declaration record (stripping any legacy kind prefix in one place). */
  public String declarationName(Address address, String expectedPrefix) {
    String raw = rawName(address);
    if (raw == null || raw.isEmpty()) return null;
    if (expectedPrefix != null && raw.startsWith(expectedPrefix)) {
      return raw.substring(expectedPrefix.length());
    }
    return raw;
  }

  public Long integerAt(Address addr) {
    JsonObject obj = jsonAt(addr);
    return obj != null && obj.has("integer") && obj.get("integer").isJsonPrimitive()
        ? obj.get("integer").getAsLong() : null;
  }

  /** Pool slot patchability, preferring the explicit boolean emitted by DartClusterParser. */
  public static boolean isPoolSlotPatchable(JsonObject slot, String entryKind, int bits, int stableBits) {
    if ("EMPTY".equals(entryKind) || "NATIVE".equals(entryKind)) return true;
    if (slot != null && slot.has("patchable") && slot.get("patchable").isJsonPrimitive()) {
      return slot.get("patchable").getAsBoolean();
    }
    if ("TAGGED".equals(entryKind) && stableBits >= 0 && bits == stableBits) {
      return false;
    }
    int notPatchableBit = (stableBits >= 0 && (stableBits & 0x80) != 0) ? 0x80 : 0x10;
    return (bits & notPatchableBit) == 0;
  }

  /** Single authoritative predicate for whether a persisted PP slot holds a stable TAGGED object.
   * Shared by DartPoolValues, DartConstantPool, and DartObjectIndex so constant folding and
   * receiver/object propagation never disagree on patchable slots.
   */
  public static boolean isStableTaggedSlot(JsonObject slot) {
    if (slot == null || !slot.has("poolRef")) return false;
    String entryKind = str(slot, "kind");
    if (!"TAGGED".equals(entryKind)) return false;
    int bits = slot.has("bits") && slot.get("bits").isJsonPrimitive() ? slot.get("bits").getAsInt() : 0;
    int stableBits = slot.has("stableTaggedBits") && slot.get("stableTaggedBits").isJsonPrimitive()
        ? slot.get("stableTaggedBits").getAsInt() : -1;
    return !isPoolSlotPatchable(slot, "TAGGED", bits, stableBits)
        && DartObjectGraph.stableTagged(slot);
  }

  public static Long doubleBits(JsonObject obj) {
    if (obj == null) return null;
    if (obj.has("doubleBits") && obj.get("doubleBits").isJsonPrimitive()) {
      return obj.get("doubleBits").getAsLong();
    }
    var scalars = serializedScalars(obj);
    if (scalars != null && !scalars.isEmpty()) {
      return scalars.get(0).getAsLong();
    }
    return null;
  }

  /** Collect all persisted L2 static fields (normal + shared) for static-field-table typing. */
  public List<StaticFieldFact> staticFields() {
    var result = new ArrayList<StaticFieldFact>();
    final int maxAllowedId = 65535;
    var iter = facts.getPropertyIterator();
    while (iter.hasNext()) {
      Address addr = iter.next();
      String raw = facts.getString(addr);
      if (raw == null || !raw.contains("\"isStatic\":true")) continue;
      JsonObject obj = parseObject(raw);
      if (obj == null || !obj.has("storage") || !obj.get("storage").isJsonObject()) continue;
      var st = obj.getAsJsonObject("storage");
      if (!st.has("isStatic") || !st.get("isStatic").getAsBoolean()) continue;
      if (!st.has("offsetOrId") || !st.get("offsetOrId").isJsonPrimitive()) continue;
      long idLong = st.get("offsetOrId").getAsLong();
      if (idLong < 0 || idLong > maxAllowedId) continue;
      int id = (int) idLong;
      boolean shared = st.has("shared") && st.get("shared").getAsBoolean();

      String rawFieldName = declarationName(addr, "Field ");
      if (rawFieldName == null || rawFieldName.isBlank()) rawFieldName = "static_" + id;

      String fullOwner = null;
      String shortOwner = "";
      int ownerRef = ownerRefId(obj);
      if (ownerRef > 0) {
        Address ownerAddr = refAddress(addr, ownerRef);
        if (ownerAddr != null) {
          var owner = resolve(ownerAddr);
          if (isClass(owner)) {
            fullOwner = declarationName(owner.address(), "Class ");
            shortOwner = trailingSegment(fullOwner);
          } else if (isLibrary(owner)) {
            fullOwner = declarationName(owner.address(), "Library ");
            String seg = trailingSegment(fullOwner);
            if (seg.endsWith(".dart")) seg = seg.substring(0, seg.length() - 5);
            shortOwner = seg;
          }
        }
      }
      result.add(new StaticFieldFact(id, shared, rawFieldName, fullOwner, shortOwner));
    }
    return result;
  }

  public static int ownerRefId(JsonObject obj) {
    if (obj == null) return -1;
    if (obj.has("object") && obj.get("object").isJsonObject()) {
      var o = obj.getAsJsonObject("object");
      if (o.has("ownerRefId")) return o.get("ownerRefId").getAsInt();
      if (o.has("ownerRef")) return o.get("ownerRef").getAsInt();
    }
    if (obj.has("declaration") && obj.get("declaration").isJsonObject()) {
      var d = obj.getAsJsonObject("declaration");
      if (d.has("ownerRefId")) return d.get("ownerRefId").getAsInt();
    }
    return -1;
  }

  public static boolean matchesCid(Map<String, Integer> cids, String key, int cid) {
    Integer expected = cids.get(key);
    return expected != null && expected > 0 && expected == cid;
  }

  public static int serializedCid(JsonObject obj) {
    if (obj == null || !obj.has("serialized") || !obj.get("serialized").isJsonObject()) return -1;
    var ser = obj.getAsJsonObject("serialized");
    return ser.has("cid") ? ser.get("cid").getAsInt() : -1;
  }

  public static JsonArray serializedRefs(JsonObject obj) {
    if (obj == null || !obj.has("serialized") || !obj.get("serialized").isJsonObject()) return null;
    var ser = obj.getAsJsonObject("serialized");
    return ser.has("references") && ser.get("references").isJsonArray()
        ? ser.getAsJsonArray("references") : null;
  }

  public static JsonArray serializedScalars(JsonObject obj) {
    if (obj == null || !obj.has("serialized") || !obj.get("serialized").isJsonObject()) return null;
    var ser = obj.getAsJsonObject("serialized");
    return ser.has("scalars") && ser.get("scalars").isJsonArray()
        ? ser.getAsJsonArray("scalars") : null;
  }

  public static JsonObject parseObject(String raw) {
    if (raw == null || raw.isEmpty()) return null;
    try {
      return JsonParser.parseString(raw).getAsJsonObject();
    } catch (RuntimeException e) {
      return null;
    }
  }

  public static String str(JsonObject obj, String key) {
    return obj != null && obj.has(key) && obj.get(key).isJsonPrimitive()
        ? obj.get(key).getAsString() : null;
  }

  /** True iff every L2 Function owning {@code entry} is proved to return a
   * boxed word in x0/RAX: either a ClosureFunction whose FunctionType declares
   * a non-void result, or a FieldInitializer (invoked by InitStaticFieldStub /
   * InitLateStaticFieldStub which always stores x0/RAX into the static field
   * table) whose FunctionType, if present, is not void_type. */
  public boolean isNonVoidWordCode(Address entry) {
    if (entry == null) return false;
    boolean sawFunction = false;
    for (var ref : DartObjectGraph.to(program, entry)) {
      var obj = jsonAt(ref.getFromAddress());
      if (obj == null || !obj.has("functionInfo") || !obj.get("functionInfo").isJsonObject()) continue;
      sawFunction = true;
      var info = obj.getAsJsonObject("functionInfo");
      String fnRole = str(info, "role");
      boolean isFieldInit = "FieldInitializer".equals(fnRole);
      if (!"ClosureFunction".equals(fnRole) && !isFieldInit) return false;
      int sigRef = info.has("signatureRefId") ? info.get("signatureRefId").getAsInt() : -1;
      if (sigRef <= 0) {
        if (isFieldInit) continue;
        return false;
      }
      var sigAddr = refAddress(ref.getFromAddress(), sigRef);
      var sigObj = jsonAt(sigAddr);
      if (sigObj == null) {
        if (isFieldInit) continue;
        return false;
      }
      if ("null".equals(str(sigObj, "baseRole"))) {
        if (isFieldInit) continue;
        return false;
      }
      int resultRef = functionTypeResultRef(sigAddr, sigObj);
      if (resultRef <= 0) {
        if (isFieldInit) continue;
        return false;
      }
      var res = resolve(refAddress(sigAddr, resultRef));
      if (res == null || res.json() == null) return false;
      String role = baseRole(res);
      if ("void_type".equals(role) || "null".equals(role)) return false;
      if ("dynamic_type".equals(role)) continue;
      var rj = res.json();
      boolean isType = rj.has("type") || rj.has("typeClassRef") || rj.has("signature")
          || matchesCid(res.cids(), "typeParameter", res.cid())
          || matchesCid(res.cids(), "recordType", res.cid());
      if (!isType) return false;
    }
    return sawFunction;
  }

  /** Decode a persisted Dart String object at {@code identity}, or {@code null}. */
  public String readStringAt(Address identity) {
    if (identity == null) return null;
    var resolved = resolve(identity);
    if (resolved == null || resolved.json() == null) return null;
    return DartPoolValues.readObjectString(this, resolved.json());
  }

  /** True for Dart Function roles that participate in virtual GDT dispatch. */
  public static boolean isDispatchableRole(String role) {
    if (role == null) return false;
    return switch (role) {
      case "RegularFunction", "GetterFunction", "SetterFunction",
          "ImplicitGetter", "ImplicitSetter", "MethodExtractor" -> true;
      default -> false;
    };
  }

  /** Validate a Dart method name before publishing into comments or summaries. */
  public static String sanitizeMethodName(String text) {
    if (text == null || text.isBlank() || text.length() > 128) return null;
    if (text.codePoints().anyMatch(Character::isISOControl)) return null;
    return text;
  }

  /** Shared code can have multiple Function owners. Return the unique Dart
   * method name if every candidate entry's Function owners agree on it. */
  public String commonMethodName(java.util.Set<Address> entries) {
    if (entries == null || entries.isEmpty()) return null;
    String common = null;
    for (var entry : entries) {
      boolean found = false;
      for (var edge : DartObjectGraph.to(program, entry)) {
        Address identity = edge.getFromAddress();
        var obj = jsonAt(identity);
        if (obj == null || !obj.has("functionInfo")) continue;
        var info = obj.getAsJsonObject("functionInfo");
        if (!isDispatchableRole(str(info, "role")) || !"true".equals(str(info, "hasThis"))
            || !info.has("nameRefId")) return null;
        String text = sanitizeMethodName(readStringAt(refAddress(identity, info.get("nameRefId").getAsInt())));
        if (text == null || (common != null && !common.equals(text))) return null;
        common = text;
        found = true;
      }
      if (!found) return null;
    }
    return common;
  }

  /**
   * For a GDT-dispatched virtual instance method/getter at {@code entry},
   * find a concrete peer implementation (ancestor first, else sibling sharing a
   * non-Object superclass) occupying the exact same GDT selector
   * ({@code mySlot - myCid == peerSlot - peerCid}) with the same interned
   * {@code nameRefId}. Returns empty unless every L2 Function owning
   * {@code entry} resolves to such a peer.
   */
  public java.util.List<java.util.List<Address>> inheritedDispatchImplementations(Address entry) {
    if (entry == null) return java.util.List.of();
    var mySlots = dispatchSlots(entry);
    if (mySlots.isEmpty()) return java.util.List.of();
    var results = new java.util.ArrayList<java.util.List<Address>>();
    boolean sawFunction = false;
    for (var ref : DartObjectGraph.to(program, entry)) {
      var fnAddr = ref.getFromAddress();
      var obj = jsonAt(fnAddr);
      if (obj == null || !obj.has("functionInfo") || !obj.get("functionInfo").isJsonObject()) continue;
      sawFunction = true;
      var info = obj.getAsJsonObject("functionInfo");
      if (info.has("isStatic") && info.get("isStatic").getAsBoolean()) return java.util.List.of();
      String role = str(info, "role");
      if (!"RegularFunction".equals(role) && !"GetterFunction".equals(role)
          && !"ImplicitGetter".equals(role)) return java.util.List.of();
      int ownerRef = info.has("ownerRefId") ? info.get("ownerRefId").getAsInt() : -1;
      int nameRef = info.has("nameRefId") ? info.get("nameRefId").getAsInt() : -1;
      if (ownerRef <= 1 || nameRef <= 1) return java.util.List.of();
      var ownerCls = resolve(refAddress(fnAddr, ownerRef));
      long myCid = classIdOf(ownerCls);
      if (myCid < 0) return java.util.List.of();
      var ancestors = ancestorClasses(ownerCls);
      Address peer = findAncestorDispatchImpl(entry, ancestors, myCid, nameRef, mySlots);
      java.util.List<Address> candidates = peer != null ? java.util.List.of(peer)
          : findSiblingDispatchImpls(entry, fnAddr, ownerCls, ancestors, myCid, nameRef, mySlots);
      if (candidates.isEmpty()) return java.util.List.of();
      results.add(candidates);
    }
    return sawFunction ? results : java.util.List.of();
  }

  private record ClassNode(Address address, int refId, long cid, boolean hasSuper) {}

  private java.util.List<ClassNode> ancestorClasses(ResolvedObject ownerCls) {
    var chain = new java.util.ArrayList<ClassNode>();
    var cur = ownerCls;
    var visited = new java.util.HashSet<Address>();
    visited.add(cur.address());
    for (int depth = 0; depth < 8; depth++) {
      var obj = cur.json().getAsJsonObject("object");
      int superTypeRef = obj.has("superTypeRefId") ? obj.get("superTypeRefId").getAsInt() : -1;
      if (superTypeRef <= 1) break;
      var st = resolve(refAddress(cur.address(), superTypeRef));
      if (st == null || st.json() == null || !st.json().has("typeClassRef")) break;
      int superClsRef = st.json().get("typeClassRef").getAsInt();
      if (superClsRef <= 1) break;
      var superCls = resolve(refAddress(st.address(), superClsRef));
      long superCid = classIdOf(superCls);
      if (superCid < 0 || !visited.add(superCls.address())) break;
      var superObj = superCls.json().getAsJsonObject("object");
      boolean superHasSuper = superObj.has("superTypeRefId")
          && superObj.get("superTypeRefId").getAsInt() > 1;
      chain.add(new ClassNode(superCls.address(), superClsRef, superCid, superHasSuper));
      cur = superCls;
    }
    return chain;
  }

  private Address findAncestorDispatchImpl(Address entry, java.util.List<ClassNode> ancestors,
      long myCid, int nameRef, java.util.Set<Long> mySlots) {
    for (var superCls : ancestors) {
      Address match = matchClassDispatchMethod(entry, superCls.address(), superCls.refId(),
          superCls.cid(), myCid, nameRef, mySlots);
      if (match != null) return match;
    }
    return null;
  }

  private java.util.List<Address> findSiblingDispatchImpls(Address entry, Address fnAddr,
      ResolvedObject ownerCls, java.util.List<ClassNode> myAncestors, long myCid, int nameRef,
      java.util.Set<Long> mySlots) {
    // Require a shared non-root ancestor (every class except dart:core::Object
    // has superTypeRefId > 1), so unrelated Object subclasses never pair.
    var sharedAncestors = new java.util.HashSet<Address>();
    for (var a : myAncestors) {
      if (a.hasSuper()) sharedAncestors.add(a.address());
    }
    if (sharedAncestors.isEmpty()) return java.util.List.of();
    Address nameAddr = refAddress(fnAddr, nameRef);
    var seen = new java.util.LinkedHashSet<Address>();
    int checked = 0;
    for (var ref : DartObjectGraph.to(program, nameAddr)) {
      if (++checked > 4096 || seen.size() >= 8) break;
      var pfnAddr = ref.getFromAddress();
      var pfnObj = jsonAt(pfnAddr);
      if (pfnObj == null || !pfnObj.has("functionInfo")
          || !pfnObj.get("functionInfo").isJsonObject()) continue;
      var pinfo = pfnObj.getAsJsonObject("functionInfo");
      if (pinfo.has("isStatic") && pinfo.get("isStatic").getAsBoolean()) continue;
      int pName = pinfo.has("nameRefId") ? pinfo.get("nameRefId").getAsInt() : -1;
      int pOwner = pinfo.has("ownerRefId") ? pinfo.get("ownerRefId").getAsInt() : -1;
      if (pName != nameRef || pOwner <= 1) continue;
      Address peerEntry = functionCodeEntry(pfnAddr);
      if (peerEntry == null || peerEntry.equals(entry) || seen.contains(peerEntry)) continue;
      var peerCls = resolve(refAddress(pfnAddr, pOwner));
      long peerCid = classIdOf(peerCls);
      if (peerCid < 0 || peerCls.address().equals(ownerCls.address())) continue;
      var peerSlots = dispatchSlots(peerEntry);
      if (!sharesSelector(mySlots, myCid, peerSlots, peerCid)) continue;
      boolean related = false;
      for (var pa : ancestorClasses(peerCls)) {
        if (sharedAncestors.contains(pa.address())) {
          related = true;
          break;
        }
      }
      if (related) seen.add(peerEntry);
    }
    return new java.util.ArrayList<>(seen);
  }

  private Address matchClassDispatchMethod(Address entry, Address superClsAddr, int superClsRef,
      long superCid, long myCid, int nameRef, java.util.Set<Long> mySlots) {
    Address matched = null;
    for (var ref : DartObjectGraph.to(program, superClsAddr)) {
      var sfnObj = jsonAt(ref.getFromAddress());
      if (sfnObj == null || !sfnObj.has("functionInfo")
          || !sfnObj.get("functionInfo").isJsonObject()) continue;
      var sinfo = sfnObj.getAsJsonObject("functionInfo");
      if (sinfo.has("isStatic") && sinfo.get("isStatic").getAsBoolean()) continue;
      int sOwner = sinfo.has("ownerRefId") ? sinfo.get("ownerRefId").getAsInt() : -1;
      int sName = sinfo.has("nameRefId") ? sinfo.get("nameRefId").getAsInt() : -1;
      if (sOwner != superClsRef || sName != nameRef) continue;
      Address superEntry = functionCodeEntry(ref.getFromAddress());
      if (superEntry == null || superEntry.equals(entry)) continue;
      var superSlots = dispatchSlots(superEntry);
      if (!sharesSelector(mySlots, myCid, superSlots, superCid)) continue;
      if (matched != null && !matched.equals(superEntry)) return null;
      matched = superEntry;
    }
    return matched;
  }

  private java.util.Set<Long> dispatchSlots(Address entry) {
    var slots = new java.util.HashSet<Long>();
    for (var ref : DartObjectGraph.to(program, entry)) {
      var obj = jsonAt(ref.getFromAddress());
      if (obj != null && "DispatchCodeIndex".equals(str(obj, "kind")) && obj.has("index")) {
        slots.add(obj.get("index").getAsLong());
      }
    }
    return slots;
  }

  private static boolean sharesSelector(java.util.Set<Long> mySlots, long myCid,
      java.util.Set<Long> superSlots, long superCid) {
    for (long ms : mySlots) {
      long target = (ms - myCid) + superCid;
      if (superSlots.contains(target)) return true;
    }
    return false;
  }

  private static long classIdOf(ResolvedObject cls) {
    if (cls == null || cls.json() == null || !cls.json().has("object")
        || !cls.json().get("object").isJsonObject()) return -1;
    var obj = cls.json().getAsJsonObject("object");
    return obj.has("classId") ? obj.get("classId").getAsLong() : -1;
  }

  private Address functionCodeEntry(Address fnRecord) {
    Address found = null;
    for (var edge : DartObjectGraph.from(program, fnRecord)) {
      Address to = edge.getToAddress();
      if (program.getFunctionManager().getFunctionAt(to) == null) continue;
      if (found != null && !found.equals(to)) return null;
      found = to;
    }
    return found;
  }

  /** Resolved AbstractType address for a FunctionType's return type, or {@code null}. */
  public Address functionTypeResultTypeAddress(Address sigAddr) {
    if (sigAddr == null) return null;
    var resolved = resolve(sigAddr);
    if (resolved == null || resolved.json() == null) return null;
    int ref = functionTypeResultRef(resolved.address(), resolved.json());
    if (ref <= 0) return null;
    var target = resolve(refAddress(resolved.address(), ref));
    return target == null ? null : target.address();
  }

  /**
   * Ordered resolved AbstractType addresses for a FunctionType's parameter_types
   * Array (excluding the Array's leading type_arguments slot), or empty if absent.
   */
  public List<Address> functionTypeParamTypeAddresses(Address sigAddr) {
    if (sigAddr == null) return List.of();
    var resolved = resolve(sigAddr);
    if (resolved == null || resolved.json() == null) return List.of();
    var refs = serializedRefs(resolved.json());
    if (refs == null || refs.size() < 5) return List.of();
    // Dart 2.12-3.0 puts parameter_types at references[3]; Dart 3.1+ at references[4].
    var arr = resolve(refAddress(resolved.address(), refs.get(3).getAsInt()));
    if (!isArrayObject(arr)) {
      arr = resolve(refAddress(resolved.address(), refs.get(4).getAsInt()));
      if (!isArrayObject(arr)) return List.of();
    }
    if (arr.json() == null || "empty_array".equals(baseRole(arr))) return List.of();
    var elemRefs = serializedRefs(arr.json());
    if (elemRefs == null || elemRefs.size() <= 1 || elemRefs.size() > 64) return List.of();
    var out = new ArrayList<Address>(elemRefs.size() - 1);
    for (int i = 1; i < elemRefs.size(); i++) {
      int elemRef = elemRefs.get(i).getAsInt();
      var elem = elemRef > 0 ? resolve(refAddress(arr.address(), elemRef)) : null;
      out.add(elem == null ? null : elem.address());
    }
    return out;
  }

  private int functionTypeResultRef(Address sigAddr, JsonObject sigObj) {
    if (sigObj.has("signature") && sigObj.get("signature").isJsonObject()) {
      var sig = sigObj.getAsJsonObject("signature");
      if (sig.has("resultTypeRefId")) {
        int ref = sig.get("resultTypeRefId").getAsInt();
        if (ref > 0) return ref;
      }
    }
    // Pre-existing DB fallback: Dart 2.12-3.0 puts parameter_types (Array) at
    // references[3] and result_type at [2]; Dart 3.1+ shifts result_type to [3].
    var refs = serializedRefs(sigObj);
    if (refs == null || refs.size() < 5) return -1;
    var r3 = resolve(refAddress(sigAddr, refs.get(3).getAsInt()));
    if (isArrayObject(r3)) return refs.get(2).getAsInt();
    var r1 = resolve(refAddress(sigAddr, refs.get(1).getAsInt()));
    var r4 = resolve(refAddress(sigAddr, refs.get(4).getAsInt()));
    if ((r1 != null && r1.json() != null && r1.json().has("integer")) || isArrayObject(r4)) {
      return refs.get(3).getAsInt();
    }
    return -1;
  }

  private boolean isArrayObject(ResolvedObject obj) {
    if (obj == null) return false;
    String role = baseRole(obj);
    return "empty_array".equals(role)
        || matchesCid(obj.cids(), "array", obj.cid())
        || matchesCid(obj.cids(), "immutableArray", obj.cid());
  }

  private static String trailingSegment(String qualified) {
    if (qualified == null || qualified.isEmpty()) return "";
    int sep = qualified.lastIndexOf("::");
    return sep >= 0 ? qualified.substring(sep + 2) : qualified;
  }
}
