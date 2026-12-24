package ghidart.analysis;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import ghidart.importer.B4aFacts;
import ghidart.snapshot.DartDispatchTable;
import ghidart.snapshot.DartObjectGraph;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

/** Task-local view of saved declarations and initial objects. Scope and
 * identity are resolved here, before any SSA values are interpreted.
 */
final class DartObjectIndex {
  record PoolValue(Address type, Address instance) {}
  record ClassInfo(Address identity, int cid, long size, int word, long unboxed,
      Address parent, String typePath, Map<Long, Address> fields) {}
  record InstanceSlotFact(long byteOffset, Address targetAddress, Long unboxed) {}
  record InstanceFact(Address type, boolean isImmutable, Map<Long, InstanceSlotFact> slots) {}

  private final Program program;
  private final Map<Address, ClassInfo> classes = new HashMap<>();
  private final Map<Address, Address> allocations = new HashMap<>();
  private final Set<Address> allocatorStubs = new HashSet<>();
  private final Map<String, Address> nativeClasses = new HashMap<>();
  private final Set<Address> conflictingAllocations = new HashSet<>();
  private final Map<Address, Address> instances = new HashMap<>();
  private final Set<Address> immutableInstances = new HashSet<>();
  private final Map<Address, InstanceFact> instanceFacts = new HashMap<>();
  private final Map<Address, Address> strings = new HashMap<>();
  private final Map<Address, Address> exportedPoolClasses = new HashMap<>();
  private final Map<Address, Address> fieldLayoutClasses = new HashMap<>();
  private Address contextClass;
  private Address closureClass;
  // A missing fixed count leaves the position of a stack receiver unknown.
  record Receiver(Address owner, Integer parameters, boolean stackOnly, int optional) {}
  // A stripped signature can lose the parameter count while the function
  // kind and instance flag still establish a managed method entry.
  private final Set<Address> methods = new HashSet<>();
  private final Map<Address, Receiver> receivers = new HashMap<>();
  private final Set<Address> conflictingReceivers = new HashSet<>();
  private record MethodDecl(Address ownerClass, Address nameAddress) {}
  private record SelectorKey(Address scope, long selectorSlot) {}
  private final Map<Long, Map<Integer, Address>> allClassesByScope = new HashMap<>();
  private final Map<Address, Integer> allClassCids = new HashMap<>();
  private final Map<Address, Address> allClassParents = new HashMap<>();
  private final Map<Address, java.util.List<MethodDecl>> entryMethods = new HashMap<>();
  private final Map<SelectorKey, String> selectorMethodCache = new HashMap<>();
  private ghidart.snapshot.DartObjectFacts objectFacts;

  private DartObjectIndex(Program program) {
    this.program = program;
  }

  record Metadata(DartObjectIndex objects, DartDispatchTable tables) {}

  /** Index metadata once per analysis invocation, not once per function. */
  static Metadata read(Program program, TaskMonitor monitor) throws CancelledException {
    var index = new DartObjectIndex(program);
    var facts = program.getUsrPropertyManager().getStringPropertyMap(DartObjectGraph.FACTS);
    // L2 may retain the VM while rejecting the isolate. Its facts remain useful
    // in VM code, and the matching export still supplies application layouts.
    if (program.getMemory().getBlock("DartObjects_isolate") == null) index.readExport(monitor);
    monitor.setMessage("Indexing validated Dart class, field, instance and receiver facts");
    monitor.setIndeterminate(true);

    var declarations = new HashMap<Address, JsonObject>();
    var typeRecords = new HashMap<Address, JsonObject>();
    var codeEntries = new HashMap<Address, JsonObject>();
    var functionFacts = new HashMap<Address, JsonObject>();

    var tables = DartDispatchTable.read(program, monitor, (address, json) -> {
      if (json.contains("\"kind\":\"Class\"") || json.contains("\"kind\":\"Field\"")) {
        declarations.put(address, JsonParser.parseString(json).getAsJsonObject());
      } else if (json.contains("\"typeClassRef\"")) {
        typeRecords.put(address, JsonParser.parseString(json).getAsJsonObject());
      } else if (json.contains("\"functionInfo\"")) {
        functionFacts.put(address, JsonParser.parseString(json).getAsJsonObject());
      } else if (json.contains("\"kind\":\"Code\"")) {
        codeEntries.put(address, JsonParser.parseString(json).getAsJsonObject());
      } else if (json.contains("\"kind\":\"String\"")) {
        var strObj = JsonParser.parseString(json).getAsJsonObject();
        if (strObj.has("payload")) {
          Address payload = program.getAddressFactory().getAddress(strObj.get("payload").getAsString());
          if (payload != null) index.strings.put(address, payload);
        }
      }
    });
    if (facts == null) return new Metadata(index, tables);

    // 1. Classes & closed-world implementation tracking (ImplementedBit + interfaces)
    var hasStateBits = new HashSet<Address>();
    var implemented = new HashSet<Address>();
    for (var entry : declarations.entrySet()) {
      monitor.checkCancelled();
      var json = entry.getValue();
      if (!json.get("kind").getAsString().equals("Class")) continue;
      var cls = json.getAsJsonObject("object");
      Address identity = entry.getKey();
      if (cls.has("classId")) {
        int allCid = cls.get("classId").getAsInt();
        index.allClassCids.put(identity, allCid);
        index.allClassesByScope
            .computeIfAbsent(identity.getOffset() >>> 32, ignored -> new HashMap<>())
            .put(allCid, identity);
      }
      if (cls.has("stateBits")) {
        hasStateBits.add(identity);
        // Dart VM Class::ImplementedBit (bit 1 of state_bits_): true iff any
        // class implements this class via `implements` (breaking layout prefix).
        if ((cls.get("stateBits").getAsInt() & 2) != 0) implemented.add(identity);
      }
      if (!json.has("layout")) continue;
      var layout = json.getAsJsonObject("layout");
      int cid = cls.get("classId").getAsInt();
      int word = layout.get("word").getAsInt();
      long size = layout.get("size").getAsLong();
      int parentRef = layout.has("parentRef") ? layout.get("parentRef").getAsInt() : -1;
      Address parent = parentRef <= 0 ? null
          : relative(identity, parentRef, cls.get("refId").getAsInt());
      index.classes.put(identity, new ClassInfo(identity, cid, size, word,
          cls.get("unboxedFields").getAsLong(), parent,
          layout.has("typePath") ? layout.get("typePath").getAsString() : null, new HashMap<>()));
      if (parent != null) index.allClassParents.put(identity, parent);
      if (layout.has("vmLayout")) {
        String vmLayout = layout.get("vmLayout").getAsString();
        if ("Context".equals(vmLayout) && index.contextClass == null) index.contextClass = identity;
        else if ("Closure".equals(vmLayout) && index.closureClass == null) index.closureClass = identity;
      }
    }

    for (var cls : index.classes.values()) {
      if (cls.typePath != null) index.nativeClasses.put(cls.typePath, cls.identity);
    }

    var typeClasses = new HashMap<Address, Address>();
    for (var entry : typeRecords.entrySet()) {
      monitor.checkCancelled();
      var json = entry.getValue();
      if (!json.has("type") || !json.has("typeClassRef")) continue;
      int selfRef = json.getAsJsonObject("type").get("refId").getAsInt();
      Address target = relative(entry.getKey(), json.get("typeClassRef").getAsInt(), selfRef);
      if (index.allClassCids.containsKey(target)) typeClasses.put(entry.getKey(), target);
    }

    // Complete superclass links for VM/built-in classes without instance layouts
    // (e.g. _OneByteString -> _StringBase, _Uint8List -> _TypedList).
    for (var entry : declarations.entrySet()) {
      monitor.checkCancelled();
      var json = entry.getValue();
      if (!json.get("kind").getAsString().equals("Class")) continue;
      Address identity = entry.getKey();
      if (index.allClassParents.containsKey(identity)) continue;
      var cls = json.getAsJsonObject("object");
      if (!cls.has("superTypeRefId") || !cls.has("refId")) continue;
      int superRef = cls.get("superTypeRefId").getAsInt();
      if (superRef <= 1) continue;
      Address superType = relative(identity, superRef, cls.get("refId").getAsInt());
      Address superClass = typeClasses.get(superType);
      if (superClass != null) index.allClassParents.put(identity, superClass);
    }

    // Defense-in-depth: also mark every class listed in any Class.interfaces
    // array (and its superclasses) as implemented.
    for (var entry : declarations.entrySet()) {
      monitor.checkCancelled();
      var json = entry.getValue();
      if (!json.get("kind").getAsString().equals("Class")) continue;
      var cls = json.getAsJsonObject("object");
      if (!cls.has("interfacesRefId")) continue;
      int ifacesRef = cls.get("interfacesRefId").getAsInt();
      if (ifacesRef <= 0) continue;
      Address ifacesAddr = relative(entry.getKey(), ifacesRef, cls.get("refId").getAsInt());
      for (var edge : DartObjectGraph.from(program, ifacesAddr)) {
        Address ifaceClass = typeClasses.get(edge.getToAddress());
        var seen = new HashSet<Address>();
        while (ifaceClass != null && seen.add(ifaceClass)) {
          implemented.add(ifaceClass);
          var info = index.classes.get(ifaceClass);
          ifaceClass = info == null ? null : info.parent;
        }
      }
    }

    // Verify subclass prefix compatibility defensively.
    for (var cls : index.classes.values()) {
      var seen = new HashSet<Address>();
      Address ancestor = cls.parent;
      while (ancestor != null && seen.add(ancestor)) {
        var parentInfo = index.classes.get(ancestor);
        if (parentInfo == null) break;
        if (cls.size < parentInfo.size) implemented.add(ancestor);
        ancestor = parentInfo.parent;
      }
    }

    // 2. Fields & sound closed-world declared field layout types
    for (var entry : declarations.entrySet()) {
      monitor.checkCancelled();
      var json = entry.getValue();
      if (!json.get("kind").getAsString().equals("Field") || !json.has("storage")) continue;
      var storage = json.getAsJsonObject("storage");
      if (storage.get("isStatic").getAsBoolean() || !storage.has("offsetOrId")) continue;
      var field = json.getAsJsonObject("object");
      Address owner = relative(entry.getKey(), field.get("ownerRefId").getAsInt(), field.get("refId").getAsInt());
      var cls = index.classes.get(owner);
      long offset = storage.get("offsetOrId").getAsLong();
      if (cls != null && offset >= 8 && offset + cls.word <= cls.size) {
        cls.fields.put(offset, entry.getKey());
        long slot = offset / cls.word;
        boolean unboxed = slot >= 0 && slot < 64 && ((cls.unboxed >>> slot) & 1L) != 0;
        if (!unboxed && field.has("typeRefId") && field.get("typeRefId").getAsInt() > 0) {
          Address typeAddr = relative(entry.getKey(), field.get("typeRefId").getAsInt(),
              field.get("refId").getAsInt());
          Address declared = typeClasses.get(typeAddr);
          if (declared != null && hasStateBits.contains(declared) && !implemented.contains(declared)) {
            var targetLayout = index.classes.get(declared);
            if (targetLayout != null && targetLayout.size > 8 && targetLayout.typePath != null) {
              index.fieldLayoutClasses.put(entry.getKey(), declared);
            }
          }
        }
      }
    }

    // 3. Instances (CID -> Class)
    record ScopeCid(long scope, int cid) {}
    var classIds = new HashMap<ScopeCid, Address>();
    for (var cls : index.classes.values()) {
      classIds.put(new ScopeCid(cls.identity.getOffset() >>> 32, cls.cid), cls.identity);
    }
    // Stream raw records rather than retaining a second decoded copy of every
    // object. Only instance slots belonging to a known Class survive this pass.
    for (var it = facts.getPropertyIterator(); it.hasNext();) {
      monitor.checkCancelled();
      Address address = it.next();
      String json = facts.getString(address);
      if (!json.contains("\"serialized\"") && !json.contains("\"inherited\"")) continue;
      var object = JsonParser.parseString(json).getAsJsonObject();
      var raw = object.getAsJsonObject(object.has("serialized") ? "serialized" : "inherited");
      if (raw == null || !raw.has("cid")) continue;
      Address type = classIds.get(new ScopeCid(address.getOffset() >>> 32, raw.get("cid").getAsInt()));
      if (type != null) {
        index.instances.put(address, type);
        int selfRef = raw.get("refId").getAsInt();
        Address anchor = relative(address, 0, selfRef);
        boolean isImm = object.has("immutable") && object.get("immutable").getAsBoolean();
        if (isImm) index.immutableInstances.add(address);
        if (object.has("instanceSlots")) {
          var slotsArray = object.getAsJsonArray("instanceSlots");
          var slotMap = new HashMap<Long, InstanceSlotFact>();
          for (var el : slotsArray) {
            var s = el.getAsJsonObject();
            long byteOffset = s.get("byteOffset").getAsLong();
            int targetRef = s.get("targetRef").getAsInt();
            Long unboxed = s.has("unboxed") && !s.get("unboxed").isJsonNull() ? s.get("unboxed").getAsLong() : null;
            Address targetAddr = targetRef > 0 ? anchor.add((long) targetRef * 8L) : null;
            slotMap.put(byteOffset, new InstanceSlotFact(byteOffset, targetAddr, unboxed));
          }
          index.instanceFacts.put(address, new InstanceFact(type, isImm, slotMap));
        }
      }
    }

    // 4. Code-owned allocation stubs
    for (var entry : codeEntries.entrySet()) {
      monitor.checkCancelled();
      Address address = entry.getKey();
      var code = entry.getValue().getAsJsonObject("object");
      if (code == null) continue;
      int ownerRef = code.get("ownerRef").getAsInt();
      int refId = code.get("refId").getAsInt();
      Address owner = relative(address, ownerRef, refId);

      // Allocation stub: owner is a Class
      if (index.classes.containsKey(owner)) {
        for (var ref : DartObjectGraph.from(program, address)) {
          Address target = ref.getToAddress();
          if (program.getFunctionManager().getFunctionAt(target) == null) continue;
          index.allocatorStubs.add(target);
          Address old = index.allocations.putIfAbsent(target, owner);
          if (old != null && !old.equals(owner)) index.conflictingAllocations.add(target);
        }
      }
      // VM-internal allocation stubs identified via RootReference roles.
      for (var root : DartObjectGraph.to(program, address)) {
        String raw = facts.getString(root.getFromAddress());
        if (raw == null || !raw.contains("\"kind\":\"RootReference\"")) continue;
        String role = JsonParser.parseString(raw).getAsJsonObject().get("name").getAsString();
        boolean isAlloc = DartStubContracts.isAllocatorRole(role);
        Address vmAllocated = switch (role) {
          case "object_store.allocate_context_stub", "stub.AllocateContext",
              "object_store.clone_context_stub", "stub.CloneContext" -> index.contextClass;
          case "object_store.allocate_closure_stub", "object_store.allocate_closure_generic_stub",
              "object_store.allocate_closure_ta_stub", "object_store.allocate_closure_ta_generic_stub",
              "stub.AllocateClosure1", "stub.AllocateClosure2",
              "stub.AllocateClosure3", "stub.AllocateClosure4" -> index.closureClass;
          default -> null;
        };
        if (!isAlloc && vmAllocated == null) continue;
        for (var ref : DartObjectGraph.from(program, address)) {
          Address target = ref.getToAddress();
          if (program.getFunctionManager().getFunctionAt(target) == null) continue;
          if (isAlloc) index.allocatorStubs.add(target);
          if (vmAllocated == null) continue;
          Address old = index.allocations.putIfAbsent(target, vmAllocated);
          if (old != null && !old.equals(vmAllocated)) index.conflictingAllocations.add(target);
        }
      }

    }
    // DedupInstructions shares one Code between unrelated Function declarations.
    // Code.owner is only a representative; all aliases must agree on a receiver
    // contract before a shared physical entry acquires an implementation layout.
    var nonMethods = new HashSet<Address>();
    for (var entry : functionFacts.entrySet()) {
      monitor.checkCancelled();
      Address identity = entry.getKey();
      var info = entry.getValue().getAsJsonObject("functionInfo");
      int self = info.get("refId").getAsInt();
      Address owner = relative(identity, info.get("ownerRefId").getAsInt(), self);
      String role = info.has("role") ? info.get("role").getAsString() : "";
      Receiver receiver = null;
      if (info.get("hasThis").getAsBoolean() && index.classes.containsKey(owner) && !role.isEmpty()) {
        int signatureRef = info.get("signatureRefId").getAsInt();
        String raw = signatureRef > 0 ? facts.getString(relative(identity, signatureRef, self)) : null;
        var signature = raw == null ? null
            : JsonParser.parseString(raw).getAsJsonObject().getAsJsonObject("signature");
        receiver = instanceReceiver(owner, role, signature);
      } else if ("ClosureFunction".equals(role) && index.closureClass != null) {
        int signatureRef = info.get("signatureRefId").getAsInt();
        String raw = signatureRef > 0 ? facts.getString(relative(identity, signatureRef, self)) : null;
        var signature = raw == null ? null
            : JsonParser.parseString(raw).getAsJsonObject().getAsJsonObject("signature");
        if (signature != null && signature.get("hasImplicit").getAsBoolean()
            && signature.get("numOptional").getAsInt() == 0) {
          receiver = new Receiver(index.closureClass, signature.get("numFixed").getAsInt() + 1, true, 0);
        }
      }
      MethodDecl methodDecl = null;
      if (info.get("hasThis").getAsBoolean() && index.allClassCids.containsKey(owner)
          && ghidart.snapshot.DartObjectFacts.isDispatchableRole(role)
          && info.has("nameRefId") && info.get("nameRefId").getAsInt() > 0) {
        methodDecl = new MethodDecl(owner, relative(identity, info.get("nameRefId").getAsInt(), self));
      }
      for (var ref : DartObjectGraph.from(program, identity)) {
        Address target = ref.getToAddress();
        if (program.getFunctionManager().getFunctionAt(target) == null) continue;
        if (methodDecl != null) {
          index.entryMethods.computeIfAbsent(target, ignored -> new java.util.ArrayList<>())
              .add(methodDecl);
        }
        if (info.get("hasThis").getAsBoolean() && role.equals("RegularFunction")) {
          index.methods.add(target);
        } else nonMethods.add(target);
        if (receiver == null) {
          index.conflictingReceivers.add(target);
        } else {
          Receiver old = index.receivers.putIfAbsent(target, receiver);
          if (old != null && !old.equals(receiver)) index.conflictingReceivers.add(target);
        }
      }
    }
    index.methods.removeAll(nonMethods);
    index.conflictingAllocations.forEach(index.allocations::remove);
    index.conflictingReceivers.forEach(index.receivers::remove);

    return new Metadata(index, tables);
  }

  // The precompiler can drop Function.signature through a weak reference.
  // Field accessors still have a fixed arity (SetupFieldAccessorFunction).
  // A live stack slot by itself says nothing about arity in a regular method.
  private static Receiver instanceReceiver(Address owner, String role, JsonObject signature) {
    int arity = switch (role) {
      case "GetterFunction", "ImplicitGetter" -> 1;
      case "SetterFunction", "ImplicitSetter" -> 2;
      default -> 0;
    };
    if (signature == null) {
      if (role.equals("RegularFunction")) return new Receiver(owner, null, false, 0);
      return arity == 0 ? null : new Receiver(owner, arity, false, 0);
    }
    if (!signature.get("hasImplicit").getAsBoolean()) return null;
    int fixed = signature.get("numFixed").getAsInt() + 1;
    int optional = signature.get("numOptional").getAsInt();
    if (arity != 0 && (fixed != arity || optional != 0)) return null;
    boolean stackOnly = switch (role) {
      case "MethodExtractor", "NoSuchMethodDispatcher", "InvokeFieldDispatcher",
          "DynamicInvocationForwarder", "FieldInitializer" -> true;
      default -> false;
    };
    return new Receiver(owner, fixed, stackOnly, optional);
  }

  /** Import only proven layouts and entry contracts; b4a's display strings and
   * logical signatures never supply physical parameter or value storage. */
  private void readExport(TaskMonitor monitor) throws CancelledException {
    var properties = program.getUsrPropertyManager();
    var facts = properties.getStringPropertyMap(B4aFacts.FACTS);
    var code = properties.getStringPropertyMap(B4aFacts.CODE_FACTS);
    if (facts == null || code == null) return;
    monitor.setMessage("Indexing b4a class, field, pool and receiver facts");
    monitor.setIndeterminate(true);
    var addresses = program.getAddressFactory();
    for (var it = facts.getPropertyIterator(B4aFacts.classKey(program, 0),
        B4aFacts.classKey(program, Integer.MAX_VALUE)); it.hasNext();) {
      monitor.checkCancelled();
      Address identity = it.next();
      var cls = JsonParser.parseString(facts.getString(identity)).getAsJsonObject();
      if (!cls.has("layout")) continue;
      var layout = cls.getAsJsonObject("layout");
      Map<Long, Address> fields = new HashMap<>();
      for (var field : layout.getAsJsonObject("fieldKeys").entrySet()) {
        fields.put(Long.valueOf(field.getKey()), addresses.getAddress(field.getValue().getAsString()));
      }
      var path = layout.get("typePath").getAsString();
      int cid = cls.get("id").getAsInt();
      Address parent = cls.has("sid") ? B4aFacts.classKey(program, cls.get("sid").getAsInt()) : null;
      long unboxed = layout.has("unboxed") ? layout.get("unboxed").getAsLong() : 0;
      classes.put(identity, new ClassInfo(identity, cid, cls.get("size").getAsLong(),
          layout.get("word").getAsInt(), unboxed, parent, path, fields));
      nativeClasses.put(path, identity);
    }
    for (var it = code.getPropertyIterator(); it.hasNext();) {
      monitor.checkCancelled();
      Address entry = it.next();
      var fact = JsonParser.parseString(code.getString(entry)).getAsJsonObject();
      if (fact.has("allocationCid")) {
        Address owner = B4aFacts.classKey(program, fact.get("allocationCid").getAsInt());
        if (classes.containsKey(owner)) allocations.put(entry, owner);
      } else if (fact.has("receiverCid")) {
        Address owner = B4aFacts.classKey(program, fact.get("receiverCid").getAsInt());
        if (classes.containsKey(owner)) receivers.put(entry, new Receiver(owner,
            fact.get("required").getAsInt(), fact.get("stackOnly").getAsBoolean(),
            fact.get("optional").getAsInt()));
      }
    }
    var pool = properties.getStringPropertyMap(B4aFacts.POOL_FACTS);
    if (pool == null) return;
    for (var it = pool.getPropertyIterator(); it.hasNext();) {
      monitor.checkCancelled();
      var address = it.next();
      String raw = pool.getString(address);
      if (!raw.contains("\"instanceCid\"")) continue;
      var fact = JsonParser.parseString(raw).getAsJsonObject();
      Address type = B4aFacts.classKey(program, fact.get("instanceCid").getAsInt());
      if (fact.get("stable").getAsBoolean() && classes.containsKey(type)) {
        exportedPoolClasses.put(address, type);
      }
    }
  }

  ClassInfo layout(Address type) { return classes.get(type); }
  Address allocation(Address site) { return allocations.get(site); }

  private ghidart.snapshot.DartObjectFacts facts() {
    if (objectFacts == null) objectFacts = ghidart.snapshot.DartObjectFacts.open(program);
    return objectFacts;
  }

  private boolean isSameOrSubclass(Address subClass, Address ancestorClass) {
    Address cur = subClass;
    for (int depth = 0; cur != null && depth < 64; depth++) {
      if (cur.equals(ancestorClass)) return true;
      cur = allClassParents.get(cur);
    }
    return false;
  }

  /** Unique Dart method name for a bounded set of candidate GDT targets. */
  String commonMethodName(Set<Address> entries) {
    var f = facts();
    return f == null ? null : f.commonMethodName(entries);
  }

  /**
   * Resolve the unique Dart method name for a GDT selector offset by checking
   * every class in the active snapshot scope whose GDT slot
   * {@code selectorSlot + cid} maps to a Function owned by that class or an
   * ancestor. Rejects ambiguous or offset-colliding selectors conservatively.
   */
  String dispatchSelectorMethodName(DartDispatchTable tables, Address site, long selectorSlot) {
    if (tables == null || site == null) return null;
    Address scope = tables.tableScope(site);
    if (scope == null) return null;
    var key = new SelectorKey(scope, selectorSlot);
    String cached = selectorMethodCache.get(key);
    if (cached != null) return cached.isEmpty() ? null : cached;
    var table = tables.tableFor(site);
    var scopeClasses = allClassesByScope.get(scope.getOffset() >>> 32);
    var f = facts();
    if (table == null || scopeClasses == null || f == null) {
      selectorMethodCache.put(key, "");
      return null;
    }
    // Every class `cid` (including VM/built-in classes without instance layouts)
    // whose GDT[selectorSlot + cid] points to a Function owned by `cid` or a
    // genuine ancestor must agree on a single method name. Any disagreement is
    // a real selector-offset collision and must be rejected conservatively.
    String common = null;
    for (var clsEntry : scopeClasses.entrySet()) {
      int cid = clsEntry.getKey();
      Address target = table.get(selectorSlot + cid);
      if (target == null) continue;
      var decls = entryMethods.get(target);
      if (decls == null || decls.isEmpty()) continue;
      Address classId = clsEntry.getValue();
      for (var decl : decls) {
        boolean exact = classId.equals(decl.ownerClass);
        if (!exact) {
          if (!isSameOrSubclass(classId, decl.ownerClass)) continue;
          // Exclude stray dart:core::Object methods from adjacent selector holes
          // unless Object itself maps to `target` at this selectorSlot.
          if (!allClassParents.containsKey(decl.ownerClass)) {
            Integer ownerCid = allClassCids.get(decl.ownerClass);
            if (ownerCid != null && !target.equals(table.get(selectorSlot + ownerCid))) {
              continue;
            }
          }
        }
        String name = ghidart.snapshot.DartObjectFacts.sanitizeMethodName(
            f.readStringAt(decl.nameAddress));
        if (name == null) continue;
        if (common != null && !common.equals(name)) {
          selectorMethodCache.put(key, "");
          return null;
        }
        common = name;
      }
    }
    selectorMethodCache.put(key, common == null ? "" : common);
    return common;
  }
  boolean isAllocator(Address site) { return allocatorStubs.contains(site); }
  Address nativeClass(String path) { return nativeClasses.get(path); }
  boolean instanceMethod(Address entry) { return methods.contains(entry); }
  Receiver receiver(Address entry) { return receivers.get(entry); }
  InstanceFact instance(Address identity) { return instanceFacts.get(identity); }
  Address instanceType(Address identity) { return instances.get(identity); }
  Address characters(Address identity) { return strings.get(identity); }
  boolean immutable(Address identity) { return immutableInstances.contains(identity); }
  Address fieldLayoutClass(Address field) { return fieldLayoutClasses.get(field); }

  /** Closed-world layout type of a field read at (offset, width) across all candidate classes,
   * covering declared Dart fields and VM-internal Context.parent.
   * Closure.context is deliberately left untyped here because tear-off closures store the
   * captured receiver object there rather than a lexical Context (Dart SDK raw_object.h).
   */
  Address fieldLayoutClass(Set<Address> candidates, long offset, int width) {
    Address common = commonField(candidates, offset, width);
    if (common != null) return fieldLayoutClasses.get(common);
    if (candidates.size() != 1) return null;
    Address only = candidates.iterator().next();
    var cls = classes.get(only);
    if (cls == null || width != cls.word) return null;
    if (only.equals(contextClass)) {
      long parentOffset = cls.word == 4 ? 12L : 16L;
      return offset == parentOffset ? contextClass : null;
    }
    return null;
  }

  /** A merged receiver can identify a declaration only if all its candidate
   * classes agree, including the second word of an unboxed double-width field.
   */
  Address commonField(Set<Address> candidates, long offset, int width) {
    Address common = null;
    for (var candidate : candidates) {
      var cls = classes.get(candidate);
      if (cls == null) return null;
      if (width != cls.word) {
        if (cls.word != 4 || width != 8 || offset < 8 || offset % 4 != 0
            || offset > cls.size - 8 || offset / 4 >= 63) return null;
        if (((cls.unboxed >>> (offset / 4)) & 3) != 3 || field(cls, offset + 4) != null) return null;
      }
      Address declaration = field(cls, offset);
      if (declaration == null || common != null && !common.equals(declaration)) return null;
      common = declaration;
    }
    return common;
  }

  private Address field(ClassInfo cls, long offset) {
    var seen = new HashSet<Address>();
    while (cls != null && seen.add(cls.identity)) {
      Address field = cls.fields.get(offset);
      if (field != null) return field;
      cls = classes.get(cls.parent);
    }
    return null;
  }

  static Address relative(Address identity, int ref, int self) {
    return identity.add((ref - (long) self) * 8);
  }

  private PoolValue exportedPoolValue(Address site) {
    if (exportedPoolClasses.isEmpty()) return null;
    var block = program.getMemory().getBlock("DartSlots_PP");
    if (block == null) return null;
    Address type = null;
    for (var ref : program.getReferenceManager().getReferencesFrom(site)) {
      if (ref.getSource() != SourceType.ANALYSIS || ref.getReferenceType() != RefType.READ
          || !block.contains(ref.getToAddress())) continue;
      Address candidate = exportedPoolClasses.get(ref.getToAddress());
      if (candidate == null || (type != null && !type.equals(candidate))) return null;
      type = candidate;
    }
    return type == null ? null : new PoolValue(type, null);
  }

  /** A patchable or unknown alternative prevents folding the read. Several
   * immutable objects can share a class without sharing an identity.
   */
  PoolValue poolValue(Address site) {
    var exported = exportedPoolValue(site);
    if (exported != null) return exported;
    var facts = program.getUsrPropertyManager().getStringPropertyMap(DartObjectGraph.FACTS);
    if (facts == null) return null;
    Address type = null;
    Address identity = null;
    boolean same = true;
    for (var ref : DartObjectGraph.from(program, site)) {
      if (ref.getReferenceType() != RefType.READ) continue;
      String raw = facts.getString(ref.getToAddress());
      if (raw == null) return null;
      var slot = JsonParser.parseString(raw).getAsJsonObject();
      if (!ghidart.snapshot.DartObjectFacts.isStableTaggedSlot(slot)) return null;
      boolean found = false;
      for (var target : DartObjectGraph.from(program, ref.getToAddress())) {
        Address object = target.getToAddress();
        Address candidate = instances.get(object);
        if (candidate == null || type != null && !type.equals(candidate)) return null;
        if (identity != null && !identity.equals(object)) same = false;
        identity = object;
        type = candidate;
        found = true;
      }
      if (!found) return null;
    }
    if (type == null) return null;
    return new PoolValue(type, same && immutable(identity) ? identity : null);
  }
}
