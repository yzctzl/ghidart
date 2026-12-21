package ghidart.snapshot;

import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.data.CategoryPath;
import ghidra.program.model.data.DWordDataType;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.QWordDataType;
import ghidra.program.model.data.StructureDataType;
import ghidra.program.model.data.TypedefDataType;
import ghidra.program.model.data.Undefined;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.SymbolUtilities;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import java.util.HashMap;
import java.util.Map;

/** Native class layouts from validated L2 facts, not inferred runtime heap images.
 *
 * Offsets and sizes use target compressed words (Class::target_instance_size).
 * Tagged slots are integer typedefs: they may contain Smis or tagged/compressed
 * object references, so an ordinary Ghidra pointer would have incorrect semantics.
 * Unboxed storage stays raw until a concrete numeric representation is known.
 * Types are available for inspection and explicit application; no logical Dart
 * declaration is imposed on a function's recovered physical ABI.
 */
final class DartSnapshotTypes {
  private static final CategoryPath ROOT = new CategoryPath("/Dart/L2");
  private static final com.google.gson.Gson JSON = new com.google.gson.Gson();

  static void publish(Program program, DartSnapshotAnalyzer.Snapshot snapshot,
      TaskMonitor monitor, MessageLog log) throws CancelledException {
    var objects = snapshot.objects();
    int word = objects.profile.compressedPointers ? 4 : 8;
    var path = new CategoryPath(ROOT, snapshot.scope());
    var tagged = new TypedefDataType(path, "DartTagged" + word * 8,
        word == 4 ? DWordDataType.dataType : QWordDataType.dataType);
    var classes = new java.util.ArrayList<DartClusterParser.ClassInfo>();
    var declarations = new java.util.ArrayList<DartClusterParser.FieldInfo>();
    var types = new HashMap<Integer, DartClusterParser.TypeInfo>();
    var classesByCid = new HashMap<Integer, DartClusterParser.ClassInfo>();
    for (var scope = objects; scope != null; scope = objects.header.isLoadingUnit ? scope.vm : null) {
      classes.addAll(scope.classes);
      declarations.addAll(scope.fields);
      for (var type : scope.types) types.putIfAbsent(type.refId, type);
      for (var cls : scope.classes) classesByCid.putIfAbsent(cls.classId, cls);
    }
    var fields = new HashMap<Integer, Map<Integer, DartClusterParser.FieldInfo>>();
    for (var field : declarations) {
      monitor.checkCancelled();
      var storage = objects.fieldStorage(field);
      if (storage.isStatic() || storage.offsetOrId() == null
          || storage.offsetOrId() > Integer.MAX_VALUE) continue;
      var block = program.getMemory().getBlock("DartObjects_" + snapshot.scope());
      var facts = program.getUsrPropertyManager().getStringPropertyMap(DartObjectGraph.FACTS);
      var identity = block.getStart().add(field.refId * 8L);
      String stored = facts.getString(identity);
      var json = stored == null ? new com.google.gson.JsonObject()
          : com.google.gson.JsonParser.parseString(stored).getAsJsonObject();
      json.addProperty("kind", "Field");
      json.add("object", JSON.toJsonTree(field));
      json.add("storage", JSON.toJsonTree(storage));
      facts.add(identity, json.toString());
      fields.computeIfAbsent(field.ownerRefId, ignored -> new HashMap<>())
          .putIfAbsent(storage.offsetOrId().intValue(), field);
    }
    int created = 0;
    int existing = 0;
    int skipped = 0;
    var manager = program.getDataTypeManager();

    // Closed-world implementation check (Class::ImplementedBit + Class.interfaces)
    // for sound 64-bit shifted-pointer struct fields on uncompressed targets.
    var implementedCids = new java.util.HashSet<Integer>();
    if (word == 8) {
      var byRef = new HashMap<Integer, DartClusterParser.ObjectData>();
      for (var scope = objects; scope != null; scope = objects.header.isLoadingUnit ? scope.vm : null) {
        scope.objects.forEach(byRef::putIfAbsent);
      }
      for (var cls : classes) {
        if ((cls.stateBits & 2) != 0) implementedCids.add(cls.classId);
        if (cls.interfacesRefId > 0) {
          var arr = byRef.get(cls.interfacesRefId);
          if (arr != null && arr.references() != null) {
            for (int typeRef : arr.references()) {
              var t = types.get(typeRef);
              Integer cid = t == null ? null : objects.typeClassId(t);
              var seen = new java.util.HashSet<Integer>();
              while (cid != null && seen.add(cid)) {
                implementedCids.add(cid);
                var c = classesByCid.get(cid);
                var st = c == null ? null : types.get(c.superTypeRefId);
                cid = st == null ? null : objects.typeClassId(st);
              }
            }
          }
        }
      }
      for (var cls : classes) {
        long size = (long) cls.instanceSizeInWords * word;
        var seen = new java.util.HashSet<Integer>();
        var st = types.get(cls.superTypeRefId);
        Integer cid = st == null ? null : objects.typeClassId(st);
        while (cid != null && seen.add(cid)) {
          var parent = classesByCid.get(cid);
          if (parent == null) break;
          if (size < (long) parent.instanceSizeInWords * word) implementedCids.add(cid);
          var pst = types.get(parent.superTypeRefId);
          cid = pst == null ? null : objects.typeClassId(pst);
        }
      }
    }

    // Pass 1: publish class layout metadata and pre-create empty structs so
    // forward/cyclic uncompressed 64-bit Tagged_<Class> field pointers resolve.
    record PendingClass(DartClusterParser.ClassInfo cls, String name, long size, long end,
        ghidra.program.model.address.Address identity, ghidra.program.model.data.Structure struct) {}
    var pending = new java.util.ArrayList<PendingClass>();
    var structByCid = new HashMap<Integer, DataType>();
    monitor.initialize(classes.size(), "Publishing Dart class layouts");
    for (var cls : classes) {
      monitor.checkCancelled();
      monitor.increment();
      // Predefined VM classes have specialized layouts; a Class instance-size
      // scalar alone does not describe their variable-length payloads.
      if (cls.classId < objects.profile.cids.numPredefinedCids
          || cls.classId >= objects.profile.dataLayout.topLevelOffset()) continue;
      long size = (long) cls.instanceSizeInWords * word;
      long end = (long) cls.nextFieldOffInWords * word;
      if (size < 8 || size > 16 * 1024 * 1024 || end < 8 || end > size) {
        skipped++;
        continue;
      }
      var block = program.getMemory().getBlock("DartObjects_" + snapshot.scope());
      var facts = program.getUsrPropertyManager().getStringPropertyMap(DartObjectGraph.FACTS);
      var identity = block.getStart().add(cls.refId * 8L);
      String stored = facts.getString(identity);
      // Inherited declarations in loading units may only have a raw record.
      // Publish the same typed facts locally, without borrowing parent addresses.
      var json = stored == null ? new com.google.gson.JsonObject()
          : com.google.gson.JsonParser.parseString(stored).getAsJsonObject();
      json.addProperty("kind", "Class");
      json.add("object", JSON.toJsonTree(cls));
      var retainedSuper = types.get(cls.superTypeRefId);
      Integer retainedSuperCid = retainedSuper == null ? null : objects.typeClassId(retainedSuper);
      var parentClass = retainedSuperCid == null ? null : classesByCid.get(retainedSuperCid);
      String name = objects.classNameByCid.getOrDefault(cls.classId, "anonymous");
      name = SymbolUtilities.replaceInvalidChars(name, true);
      if (name.length() > 120) name = name.substring(0, 120);
      name = "CID_" + cls.classId + "_" + name;
      json.add("layout", JSON.toJsonTree(Map.of(
          "word", word, "size", size, "parentRef", parentClass == null ? -1 : parentClass.refId,
          "typePath", path.getPath() + "/" + name)));
      facts.add(identity, json.toString());
      var old = manager.getDataType(path, name);
      if (old != null) {
        // Existing types may have user edits or attached references. Never
        // replace them or create a stream of .conflict variants on rerun.
        existing++;
        if (old instanceof ghidra.program.model.data.Structure && size > 8) {
          structByCid.put(cls.classId, old);
        }
        ghidart.importer.B4aFacts.annotateClass(program, identity, cls.classId);
      } else {
        var type = new StructureDataType(path, name, (int) size);
        type.setDescription("Dart L2 " + snapshot.scope() + " Class ref #" + cls.refId
            + "; untagged target layout, word=" + word
            + ". Tagged values are not native pointers. Allocation padding is not a field.");
        DataType resolved = manager.addDataType(type, null);
        if (resolved instanceof ghidra.program.model.data.Structure resolvedStruct) {
          pending.add(new PendingClass(cls, name, size, end, identity, resolvedStruct));
          if (size > 8) structByCid.put(cls.classId, resolvedStruct);
          created++;
        } else {
          existing++;
          ghidart.importer.B4aFacts.annotateClass(program, identity, cls.classId);
        }
      }
    }

    // Pass 2: populate struct fields now that all target structs exist.
    var pointerCache = new HashMap<Integer, DataType>();
    for (var item : pending) {
      monitor.checkCancelled();
      var cls = item.cls();
      var type = item.struct();
      long end = item.end();
      type.replaceAtOffset(0, QWordDataType.dataType, 8, "tags", "Runtime object header; absent from serialized instance fields");
      // Instance layouts include inherited storage. Recover names through the
      // retained superclass Type, not by guessing owners from matching offsets.
      // Nearest declarations win; unavailable VM bases remain unnamed slots.
      var declared = new HashMap<Integer, DartClusterParser.FieldInfo>();
      var seen = new java.util.HashSet<Integer>();
      for (var parent = cls; parent != null && seen.add(parent.refId);) {
        fields.getOrDefault(parent.refId, Map.of()).forEach(declared::putIfAbsent);
        var superType = types.get(parent.superTypeRefId);
        Integer superCid = superType == null ? null : objects.typeClassId(superType);
        parent = superCid == null ? null : classesByCid.get(superCid);
      }
      for (int offset = 8; offset < end; offset += word) {
        int index = offset / word;
        boolean unboxed = index < 64 && ((cls.unboxedFields >>> index) & 1) != 0;
        DataType storage = unboxed ? Undefined.getUndefinedDataType(word) : tagged;
        String fieldName = "slot_" + Integer.toHexString(offset);
        String description = unboxed ? "Unboxed bits; numeric type is not implied" : "Tagged value";
        var field = declared.get(offset);
        if (field != null) {
          String retained = objects.string(field.nameRefId);
          if (retained != null) {
            String clean = SymbolUtilities.replaceInvalidChars(retained, true);
            if (clean.length() > 120) clean = clean.substring(0, 120);
            fieldName = clean + "_" + Integer.toHexString(offset);
          }
          description += "; Field ref #" + field.refId;
          if (!unboxed && word == 8 && field.typeRefId > 0) {
            var fieldType = types.get(field.typeRefId);
            Integer targetCid = fieldType == null ? null : objects.typeClassId(fieldType);
            if (targetCid != null && !implementedCids.contains(targetCid)
                && structByCid.containsKey(targetCid)) {
              DataType ptr = pointerCache.computeIfAbsent(targetCid, cid -> {
                var targetStruct = structByCid.get(cid);
                var candidate = new ghidra.program.model.data.PointerTypedef(
                    "Tagged_" + targetStruct.getName(), targetStruct, 8, manager, 1L);
                var prev = manager.getDataType(candidate.getCategoryPath(), candidate.getName());
                if (prev != null) return prev.isEquivalent(candidate) ? prev : null;
                return manager.addDataType(candidate, null);
              });
              if (ptr != null) storage = ptr;
            }
          }
        } else if (cls.typeArgsOffInWords == index) {
          fieldName = "type_arguments";
        }
        type.replaceAtOffset(offset, storage, word, fieldName, description);
      }
      // L3 can be imported before or after L2. Enrich this same Structure,
      // rather than making native tagged pointers use a parallel class model.
      ghidart.importer.B4aFacts.annotateClass(program, item.identity(), cls.classId);
    }
    if (!"vm".equals(snapshot.scope())) {
      publishVmLayouts(program, snapshot, path, tagged, word, classesByCid, manager);
    }
    log.appendMsg("Dart AOT Objects", snapshot.scope() + ": " + created
        + " target class layouts, " + existing + " existing layouts preserved, " + skipped
        + " layouts without a bounded fixed extent. Browse Data Type Manager > Dart > L2.");
  }

  /** Publish sound VM-internal layouts for Context (all Dart 2.10..3.14) and
   * fixed-layout Closure (pre-MERGED_TABLE Dart 2.10..3.11 only). Variable-length
   * MERGED_TABLE Closures shift their context slot based on type arguments and
   * are intentionally excluded so element[0] is never mislabeled as context.
   */
  private static void publishVmLayouts(Program program, DartSnapshotAnalyzer.Snapshot snapshot,
      CategoryPath path, DataType tagged, int word,
      Map<Integer, DartClusterParser.ClassInfo> classesByCid,
      ghidra.program.model.data.DataTypeManager manager) {
    var objects = snapshot.objects();
    var block = program.getMemory().getBlock("DartObjects_" + snapshot.scope());
    var facts = program.getUsrPropertyManager().getStringPropertyMap(DartObjectGraph.FACTS);
    if (block == null || facts == null) return;

    DataType contextPtr = null;
    int contextCid = objects.profile.cids.context;
    if (contextCid > 0) {
      int slots = 16;
      int parentOff = word == 4 ? 0x0c : 0x10;
      int slotsOff = word == 4 ? 0x10 : 0x18;
      long contextSize = slotsOff + (long) slots * word;
      String contextName = "CID_" + contextCid + "_Context";
      var contextCls = classesByCid.get(contextCid);
      var contextIdentity = contextCls != null
          ? block.getStart().add(contextCls.refId * 8L)
          : program.getAddressFactory().getAddressSpace("OTHER").getAddress(0x30_0000_0000L + contextCid);
      if (contextCls == null) {
        DartObjectGraph.name(program, contextIdentity, "Class Context");
      }
      String stored = facts.getString(contextIdentity);
      var json = stored == null ? new com.google.gson.JsonObject()
          : com.google.gson.JsonParser.parseString(stored).getAsJsonObject();
      json.addProperty("kind", "Class");
      if (contextCls != null) {
        json.add("object", JSON.toJsonTree(contextCls));
      } else {
        json.add("object", JSON.toJsonTree(Map.of(
            "refId", -1, "classId", contextCid, "stateBits", 0, "unboxedFields", 0L)));
      }
      json.add("layout", JSON.toJsonTree(Map.of(
          "word", word, "size", contextSize, "parentRef", -1,
          "typePath", path.getPath() + "/" + contextName, "vmLayout", "Context")));
      facts.add(contextIdentity, json.toString());

      var old = manager.getDataType(path, contextName);
      ghidra.program.model.data.Structure contextStruct = null;
      boolean createdContext = false;
      if (old instanceof ghidra.program.model.data.Structure existingStruct) {
        contextStruct = existingStruct;
      } else if (old == null) {
        var type = new StructureDataType(path, contextName, (int) contextSize);
        type.setDescription("Dart VM UntaggedContext (" + snapshot.scope()
            + "); untagged target layout, word=" + word
            + ". Variable-length captured slots extend from slot_0.");
        DataType resolved = manager.addDataType(type, null);
        if (resolved instanceof ghidra.program.model.data.Structure resolvedStruct) {
          contextStruct = resolvedStruct;
          createdContext = true;
        }
      }
      if (contextStruct != null && word == 8) {
        var candidate = new ghidra.program.model.data.PointerTypedef(
            "Tagged_" + contextStruct.getName(), contextStruct, 8, manager, 1L);
        var prev = manager.getDataType(candidate.getCategoryPath(), candidate.getName());
        if (prev != null) {
          if (prev.isEquivalent(candidate)) contextPtr = prev;
        } else {
          contextPtr = manager.addDataType(candidate, null);
        }
      }
      if (createdContext && contextStruct != null) {
        contextStruct.replaceAtOffset(0, QWordDataType.dataType, 8, "tags",
            "Runtime object header");
        contextStruct.replaceAtOffset(8, DWordDataType.dataType, 4, "num_variables",
            "Captured variable count");
        contextStruct.replaceAtOffset(parentOff, word == 8 && contextPtr != null ? contextPtr : tagged,
            word, "parent", "Enclosing Context");
        for (int i = 0; i < slots; i++) {
          contextStruct.replaceAtOffset(slotsOff + i * word, tagged, word,
              "slot_" + i, "Captured variable slot " + i);
        }
      }
    }

    int closureCid = objects.profile.cids.closure;
    var closureCls = closureCid > 0 ? classesByCid.get(closureCid) : null;
    if (objects.profile.codeFormat() != DartVersionProfile.CodeFormat.MERGED_TABLE
        && closureCls != null && (long) closureCls.instanceSizeInWords * word >= 8L + 6L * word) {
      long closureSize = 8L + 6L * word;
      String rawName = objects.classNameByCid.getOrDefault(closureCid, "_Closure");
      String clean = SymbolUtilities.replaceInvalidChars(rawName, true);
      if (clean.length() > 120) clean = clean.substring(0, 120);
      String closureName = "CID_" + closureCid + "_" + clean;
      var closureIdentity = block.getStart().add(closureCls.refId * 8L);
      String stored = facts.getString(closureIdentity);
      var json = stored == null ? new com.google.gson.JsonObject()
          : com.google.gson.JsonParser.parseString(stored).getAsJsonObject();
      json.addProperty("kind", "Class");
      json.add("object", JSON.toJsonTree(closureCls));
      json.add("layout", JSON.toJsonTree(Map.of(
          "word", word, "size", closureSize, "parentRef", -1,
          "typePath", path.getPath() + "/" + closureName, "vmLayout", "Closure")));
      facts.add(closureIdentity, json.toString());

      var old = manager.getDataType(path, closureName);
      if (old == null) {
        var type = new StructureDataType(path, closureName, (int) closureSize);
        type.setDescription("Dart VM fixed-layout UntaggedClosure (" + snapshot.scope()
            + "); untagged target layout, word=" + word + ".");
        DataType resolved = manager.addDataType(type, null);
        if (resolved instanceof ghidra.program.model.data.Structure closureStruct) {
          closureStruct.replaceAtOffset(0, QWordDataType.dataType, 8, "tags",
              "Runtime object header");
          closureStruct.replaceAtOffset(8, tagged, word,
              "instantiator_type_arguments", "Instantiator type arguments");
          closureStruct.replaceAtOffset(8 + word, tagged, word,
              "function_type_arguments", "Function type arguments");
          closureStruct.replaceAtOffset(8 + 2 * word, tagged, word,
              "delayed_type_arguments", "Delayed type arguments");
          closureStruct.replaceAtOffset(8 + 3 * word, tagged, word,
              "function", "Closure Function");
          closureStruct.replaceAtOffset(8 + 4 * word, tagged, word,
              "context", "Captured Context or tear-off receiver");
          closureStruct.replaceAtOffset(8 + 5 * word, tagged, word,
              "hash", "Identity hash");
        }
      } else if (old instanceof ghidra.program.model.data.Structure closureStruct) {
        // Repair older plugin-generated Closure structs that over-typed context as Context*,
        // while preserving any user-customized field name or comment.
        int contextOff = 8 + 4 * word;
        var existing = closureStruct.getComponentAt(contextOff);
        if (existing != null && "context".equals(existing.getFieldName())
            && "Captured lexical Context".equals(existing.getComment())
            && existing.getLength() == word) {
          closureStruct.replaceAtOffset(contextOff, tagged, word,
              "context", "Captured Context or tear-off receiver");
        }
      }
    }
  }
}
