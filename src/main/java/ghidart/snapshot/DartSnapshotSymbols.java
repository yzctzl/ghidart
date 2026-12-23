package ghidart.snapshot;

import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.data.QWordDataType;
import ghidra.program.model.data.StructureDataType;
import ghidra.program.model.listing.CircularDependencyException;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Namespace;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;
import ghidra.util.exception.DuplicateNameException;
import ghidra.util.exception.InvalidInputException;
import ghidra.util.task.TaskMonitor;
import java.io.IOException;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

/** Publish retained L2 identities as native namespaces, labels and navigable pool slots.
 *
 * Library URLs determine hierarchy, Class.library determines class ownership, and
 * Function.owner determines function scope. Dots in a pretty name are never parsed
 * back into ownership. Logical object/slot keys remain private records; only retained
 * character bytes and instructions receive file-backed references. This layer does not invent heap addresses
 * or substitute logical signatures for the machine ABI.
 */
final class DartSnapshotSymbols {
  private final Program program;
  private final DartSnapshotAnalyzer.Snapshot snapshot;
  private final DartClusterParser.Result objects;
  private final Address anchor;
  private final Map<Integer, Namespace> owners = new HashMap<>();
  private final Map<Integer, DartClusterParser.ClassInfo> classes = new HashMap<>();
  private final TaskMonitor monitor;
  private Namespace root;

  private DartSnapshotSymbols(Program program, DartSnapshotAnalyzer.Snapshot snapshot,
      Address anchor, TaskMonitor monitor) {
    this.program = program;
    this.snapshot = snapshot;
    this.objects = snapshot.objects();
    this.anchor = anchor;
    this.monitor = monitor;
    for (var scope = objects; scope != null; scope = scope.vm) {
      for (var cls : scope.classes) classes.putIfAbsent(cls.refId, cls);
    }
  }

  static void publish(Program program, DartSnapshotAnalyzer.Snapshot snapshot,
      Address anchor, TaskMonitor monitor, MessageLog log) throws IOException, CancelledException {
    var symbols = new DartSnapshotSymbols(program, snapshot, anchor, monitor);
    try {
      symbols.publish(log);
    } catch (InvalidInputException | DuplicateNameException | CircularDependencyException e) {
      throw new IOException("cannot publish Dart symbol hierarchy", e);
    }
  }

  private void publish(MessageLog log) throws InvalidInputException, DuplicateNameException,
      CircularDependencyException, IOException, CancelledException {
    monitor.setMessage("Organizing Dart library and class scopes");
    root = program.getGlobalNamespace();
    // Base identities keep the same indices through VM, program and loading-unit
    // reference tables. Give them names without assigning a runtime heap address.
    var baseScope = objects;
    while (baseScope.vm != null) baseScope = baseScope.vm;
    if (baseScope.roots != null) {

      for (var role : baseScope.roots.baseIdentities().entrySet()) {
        monitor.checkCancelled();
        if (role.getKey().startsWith("base.")) {
          DartObjectGraph.name(program, identity(role.getValue()), "BaseObjects::" + role.getKey().substring(5));
        }
      }
    }
    int classes = 0;
    for (var cls : objects.classes) {
      monitor.checkCancelled();
      Namespace clazz = owner(cls.refId, new HashSet<>());
      DartObjectGraph.name(program, identity(cls.refId), "Class " + clazz.getName(true));
      classes++;
    }
    for (var named : objects.namedObjects) {
      monitor.checkCancelled();
      if (named.cid == objects.profile.cids.library) {
        Namespace library = owner(named.refId, new HashSet<>());
        DartObjectGraph.name(program, identity(named.refId), "Library " + library.getName(true));
      } else if (named.cid == objects.profile.cids.field) {
        DartObjectGraph.name(program, identity(named.refId), "Field " + string(named.nameRefId, "field_" + named.refId));
      }
    }
    monitor.setMessage("Organizing Dart functions and aliases");
    int functions = 0;
    var scopedFunctions = new HashSet<Address>();
    for (var code : objects.codes) {
      monitor.checkCancelled();
      var function = snapshot.codeTarget(code).map(program.getFunctionManager()::getFunctionAt).orElse(null);
      if (function == null) continue;
      // UnknownDartCode may have a synthetic <optimized_out> Function owner.
      // Its runtime role is more specific than that placeholder.
      var declaration = "Stub".equals(objects.ownerKindByCodeSlot.get(code.clusterIndex))
          ? null : objects.named(code.ownerRef);
      String old = function.getName();
      SourceType source = function.getSymbol().getSource();
      if (source == SourceType.USER_DEFINED || source == SourceType.IMPORTED) continue;
      var currentParent = function.getParentNamespace();
      if (!currentParent.isGlobal() && !currentParent.getName(true).startsWith("Dart::")
          && !currentParent.getName(true).startsWith("Library::")
          && !java.util.Set.of("Packages", "SDK", "App", "Runtime", "Unresolved")
              .contains(currentParent.getName(true).split("::")[0])) continue;
      String pretty = objects.functionNameByCodeSlot.get(code.clusterIndex);
      String generated = "dart_" + Long.toUnsignedString(function.getEntryPoint().subtract(program.getImageBase()), 16);
      Namespace parent;
      String rawName = pretty;
      String name = fnName(pretty);
      if (declaration != null && declaration.cid == objects.profile.cids.function) {
        parent = owner(declaration.ownerRefId, new HashSet<>());
        rawName = string(declaration.nameRefId, "function_" + declaration.refId);
        name = fnName(rawName);
      } else if (declaration != null && declaration.cid == objects.profile.cids.clazz) {
        parent = owner(declaration.refId, new HashSet<>());
      } else if (declaration != null && declaration.cid == objects.profile.cids.field) {
        parent = owner(declaration.ownerRefId, new HashSet<>());
      } else {
        String kind = objects.ownerKindByCodeSlot.get(code.clusterIndex);
        parent = namespace(namespace(root, "Mint".equals(kind) || "Null".equals(kind)
            ? "Unresolved" : "Runtime", false), snapshot.scope(), false);
        name = pretty == null ? generated : name;
      }
      if (scopedFunctions.contains(function.getEntryPoint())) {
        if (pretty != null) label(function.getEntryPoint(), name, parent);
        continue;
      }
      String legacyRaw = rawName == null ? null : clean(rawName);
      String legacyPretty = pretty == null ? null
          : ghidra.program.model.symbol.SymbolUtilities.replaceInvalidChars(pretty, true);
      boolean legacyDropped = "Mint".equals(objects.ownerKindByCodeSlot.get(code.clusterIndex))
          && old.matches(".*_mint_0x[0-9a-f]+");
      boolean legacyNumberedStub = "Stub".equals(objects.ownerKindByCodeSlot.get(code.clusterIndex))
          && old.matches("stub\\[[0-9]+\\]");
      if (!old.equals(generated) && !old.equals(clean(pretty)) && !old.equals(legacyPretty)
          && !old.equals(legacyRaw)
          && !legacyDropped && !legacyNumberedStub
          && !(old.equals(name) && function.getParentNamespace().equals(parent))) continue;
      function.setParentNamespace(parent);
      function.setName(name, SourceType.ANALYSIS);
      scopedFunctions.add(function.getEntryPoint());
      functions++;
    }
    // The same validated targets drive graph references and declaration scopes.
    // In particular, loading-unit indices include the parent reference count;
    // interpreting them again as local table slots silently loses ownership.
    var destinations = DartSnapshotAnalyzer.fileTargets(program, snapshot);
    functions += publishRetainedFunctions(scopedFunctions, destinations);
    for (var unit : snapshot.units()) {
      var function = program.getFunctionManager().getFunctionAt(
          program.getImageBase().add(unit.primaryEntry()));
      if (function == null || scopedFunctions.contains(function.getEntryPoint())) continue;
      String generated = "dart_" + Long.toUnsignedString(unit.primaryEntry(), 16);
      if (function.getSymbol().getSource() == SourceType.ANALYSIS
          && function.getName().equals(generated) && function.getParentNamespace().isGlobal()) {
        function.setParentNamespace(namespace(namespace(root, "Unresolved", false), snapshot.scope(), false));
      }
    }
    // ObjectStore roots identify shared stubs even when their Code has no named
    // Function owner. Use the decoded role, never an instruction hash or address.
    var writeBarrierRoots = new HashSet<Address>();
    for (var role : objects.roots.references().entrySet()) {
      monitor.checkCancelled();
      var record = objects.objects.get(role.getValue());
      if (record == null || record.cid() != objects.profile.cids.code) continue;
      Address target = destinations.get(role.getValue());
      if (target == null) continue;
      var function = program.getFunctionManager().getFunctionAt(target);
      if (function == null || function.getSymbol().getSource() != SourceType.ANALYSIS) continue;
      if (role.getKey().equals("object_store.write_barrier_wrappers_stub")
          || role.getKey().equals("stub.WriteBarrierWrappers")) {
        writeBarrierRoots.add(target);
      }
      if (role.getKey().startsWith("stub.")
          && function.getName().equals("Stub_" + role.getKey().substring(5))) continue;
      String name = clean(role.getKey().replaceFirst("^object_store\\.", ""));
      Namespace parent = namespace(namespace(root, "Runtime", false), snapshot.scope(), false);
      if (function.getName().equals("dart_" + Long.toUnsignedString(target.subtract(program.getImageBase()), 16))) {
        function.setParentNamespace(parent);
        function.setName(name, SourceType.ANALYSIS);
      } else {
        label(target, name, parent);
      }
    }
    if (!writeBarrierRoots.isEmpty()) {
      Namespace runtimeScope = namespace(namespace(root, "Runtime", false), snapshot.scope(), false);
      for (Address wbTarget : writeBarrierRoots) {
        monitor.checkCancelled();
        splitWriteBarrierWrappers(wbTarget, runtimeScope);
      }
    }
    if (!"vm".equals(snapshot.scope())) {
      matchVmStubCopies();
    }
    // Merged Code clusters serialize these helper identities explicitly. The
    // older VM root tail does not, so no cross-version stub ordinal is guessed.
    for (var cluster : objects.clusters) {
      if (cluster.cid != objects.profile.cids.code) continue;
      for (var helper : Map.of("LazyCompile", cluster.lazyCompileRef,
          "UnknownDartCode", cluster.unknownDartCodeRef).entrySet()) {
        if (helper.getValue() <= 0) continue;
        Address target = destinations.get(helper.getValue());
        if (target != null) label(target, helper.getKey(),
            namespace(namespace(root, "Runtime", false), snapshot.scope(), false));
      }
    }
    // Give serialized graph nodes useful names while keeping their identity separate
    // from executable entries. Clicking an identity still exposes its retained fields.
    for (var code : objects.codes) {
      monitor.checkCancelled();
      var function = snapshot.codeTarget(code).map(program.getFunctionManager()::getFunctionAt).orElse(null);
      if (function == null) continue;
      DartObjectGraph.name(program, identity(code.refId), "Code " + function.getName(true));
      var declaration = objects.named(code.ownerRef);
      if (declaration != null && declaration.cid == objects.profile.cids.clazz) {
        String prefix = "Dart class allocation stub; this is not a class method. "
            + "The payload may tail-call a shared allocator. ";
        String text = prefix + "Class record: " + DartObjectGraph.describe(program, identity(declaration.refId));
        String previous = program.getListing().getComment(CommentType.EOL, function.getEntryPoint());
        if ((prefix + "Class metadata: " + identity(declaration.refId)).equals(previous)) {
          program.getListing().setComment(function.getEntryPoint(), CommentType.EOL, text);
        } else comment(function.getEntryPoint(), text);
      }
    }
    for (var named : objects.namedObjects) {
      monitor.checkCancelled();
      if (named.cid == objects.profile.cids.function) {
        DartObjectGraph.name(program, identity(named.refId), "Function " + string(named.nameRefId, "function"));
        var serialized = objects.object(named.refId);
        if (!objects.profile.codeTextOffsetDelta && serialized != null
            && serialized.scalars().length > 0 && serialized.scalars()[0] == 0) {
          comment(identity(named.refId), "Dart Function declaration has no compiled AOT body: "
              + "code_index 0 selects SDK LazyCompile, not the first instruction payload.");
        }
      }
    }
    // Serialized numeric values are useful at their logical identities too.
    // Preserve exact Double bits (including signed zero and NaN payloads), and
    // never define these artificial identity bytes as runtime numeric objects.
    for (var object : objects.objects.values()) {
      monitor.checkCancelled();
      String numeric = objects.numericValue(object.refId());
      if (numeric != null) comment(identity(object.refId()), "Dart serialized " + numeric);
    }
    collectStrings(objects, snapshot.data());
    long references = objects.header.numObjects + 1;
    int position = 0;
    var objectFacts = DartObjectFacts.open(program);
    monitor.initialize(objects.imagePoolEntries().size(), "Describing Dart pool slots");
    for (var entry : objects.imagePoolEntries()) {
      monitor.increment();
      monitor.checkCancelled();
      Address address = anchor.add((references + position++) * 8);
      DartObjectGraph.name(program, address, "Pool #" + entry.poolRef + " slot " + entry.index
          + " PP+0x" + Long.toHexString(entry.byteOffsetFromUntaggedPool()));
      var info = objectFacts != null ? DartPoolValues.describeSlotRecord(objectFacts, address) : null;
      String text;
      if (info != null) {
        text = "PP+0x" + Long.toHexString(entry.byteOffsetFromUntaggedPool())
            + " [" + entry.index + "] " + info.summary();
      } else {
        text = "PP+0x" + Long.toHexString(entry.byteOffsetFromUntaggedPool())
            + " [" + entry.index + "] " + entry.kind + " bits=0x" + Integer.toHexString(entry.bits);
        if (entry.kind == DartClusterParser.PoolEntryKind.TAGGED) {
          text += " ref #" + entry.refId;
          String value = string(entry.refId, null);
          if (value != null) text += " String " + preview(value);
          String numeric = objects.numericValue(entry.refId);
          if (numeric != null) text += " " + numeric;
        } else if (entry.kind == DartClusterParser.PoolEntryKind.IMMEDIATE) {
          text += " = 0x" + Long.toHexString(entry.imm);
        }
        text += "; snapshot value" + (entry.isPatchable(objects.profile) ? ", patchable slot" : "");
      }
      String existing = program.getListing().getComment(CommentType.EOL, address);
      if (existing == null || existing.startsWith("PP+0x")) {
        program.getListing().setComment(address, CommentType.EOL, text);
      }
    }
    Namespace unresolved = ghidart.listing.DartNamespaces.findNamespace(program, root, "Unresolved");
    ghidart.listing.DartNamespaces.prune(program, unresolved, monitor);
    log.appendMsg("Dart AOT Objects", snapshot.scope() + ": " + classes + " class records organized, "
        + functions + " scoped functions. "
        + "Browse Packages/SDK/App/Runtime for declarations; Dart records retain object and pool relationships.");
  }

  private void collectStrings(DartClusterParser.Result result, Address data)
      throws IOException, CancelledException {
    monitor.initialize(result.strings.size(), "Linking Dart string metadata");
    for (var string : result.strings) {
      monitor.increment();
      monitor.checkCancelled();
      if (result != objects || string.headerOffset < 0) continue;
      Address header = data.add(string.headerOffset);
      if (program.getListing().getDefinedDataContaining(header) == null) {
        var type = new StructureDataType(string.objectHeader ? "DartRoStringHeader" :
            "DartStringPrefix_" + string.headerLength, 0);
        if (string.objectHeader) {
          type.add(QWordDataType.dataType, "tags", "VM object tags, not character data");
          type.add(QWordDataType.dataType, "length_smi", "Number of code units, Smi encoded");
        } else {
          type.add(new ArrayDataType(ByteDataType.dataType, string.headerLength, 1),
              objects.profile.oldStringFormat ? "length" : "length_and_encoding", "Dart variable-length unsigned encoding");
        }
        try {
          program.getListing().createData(header, type);
        } catch (ghidra.program.model.util.CodeUnitInsertionException e) {
          throw new IOException("string prefix overlaps existing data at " + header, e);
        }
      }
      comment(header, "Dart " + (string.objectHeader ? "object header" : "serialized string prefix")
          + ": " + string.value.length() + " code units, " + (string.isOneByte ? "Latin-1" : "UTF-16LE")
          + "; characters at " + data.add(string.dataOffset));
    }
  }

  /** Retained Function declarations also name entries whose Code was discarded.
   * Shared implementations keep scoped aliases. Missing declarations stay unknown;
   * a dispatch-table target alone proves neither a class nor a source library.
   */
  private int publishRetainedFunctions(Set<Address> scopedFunctions, Map<Integer, Address> destinations)
      throws InvalidInputException, DuplicateNameException, CircularDependencyException,
      CancelledException {
    int changed = 0;
    for (var declaration : objects.namedObjects) {
      monitor.checkCancelled();
      if (declaration.cid != objects.profile.cids.function) continue;
      var serialized = objects.object(declaration.refId);
      if (serialized == null || serialized.scalars().length == 0
          || !objects.profile.codeTextOffsetDelta && serialized.scalars()[0] == 0) continue;
      Address target = destinations.get(declaration.refId);
      if (target == null) continue;
      var function = program.getFunctionManager().getFunctionContaining(target);
      if (function == null || function.getSymbol().getSource() == SourceType.USER_DEFINED) continue;
      Namespace parent = owner(declaration.ownerRefId, new HashSet<>());
      String rawName = string(declaration.nameRefId, "function_" + declaration.refId);
      String name = fnName(rawName);
      // A loader or b4a may already provide the physical symbol. Keep it and
      // its ownership intact; the retained declaration remains a scoped alias.
      // A normal/unchecked entry can sit inside the one physical payload owner.
      // Label that entry without splitting the body or moving its primary symbol.
      if (!function.getEntryPoint().equals(target)
          || function.getSymbol().getSource() == SourceType.IMPORTED || scopedFunctions.contains(target)) {
        label(target, name, parent);
        continue;
      }
      String generated = "dart_" + Long.toUnsignedString(target.subtract(program.getImageBase()), 16);
      if (!function.getName().equals(generated) && !function.getName().equals(clean(rawName))) {
        label(target, name, parent);
        continue;
      }
      Namespace previous = function.getParentNamespace();
      if (!previous.isGlobal() && !previous.equals(parent)
          && !ghidart.listing.DartNamespaces.unresolvedScope(previous, snapshot.scope())) {
        label(target, name, parent);
        continue;
      }
      function.setParentNamespace(parent);
      function.setName(name, SourceType.ANALYSIS);
      scopedFunctions.add(target);
      changed++;
    }
    return changed;
  }

  private Namespace owner(int ref, Set<Integer> active)
      throws InvalidInputException, DuplicateNameException, CircularDependencyException {
    if (owners.containsKey(ref)) return owners.get(ref);
    if (ref <= 0 || active.size() >= 32 || !active.add(ref)) return namespace(root, "Unresolved", false);
    var named = objects.named(ref);
    if (named == null) {
      var object = objects.object(ref);
      if (object != null && object.cid() == objects.profile.cids.patchClass) {
        int[] refs = object.references();
        if (refs.length > 0) return owner(refs[0], active);
      }
      return namespace(root, "Runtime", false);
    }
    Namespace parent;
    if (named.cid == objects.profile.cids.library) {
      var object = objects.object(ref);
      int[] refs = object == null ? new int[0] : object.references();
      String url = refs.length > 1 ? string(refs[1], null) : null;
      if (url == null || url.isEmpty()) url = "library_" + ref;
      parent = ghidart.listing.DartNamespaces.library(program, url, SourceType.ANALYSIS);
    } else {
      var cls = classes.get(ref);
      parent = owner(cls == null ? named.ownerRefId : cls.libraryRefId, active);
      String name = string(named.nameRefId, "declaration_" + ref);
      if (!name.equals("::")) {
        parent = named.cid == objects.profile.cids.clazz && cls != null
            ? ghidart.listing.DartNamespaces.clazz(program, cls.classId, parent, name, SourceType.ANALYSIS)
            : namespace(parent, named.cid == objects.profile.cids.function ? fnName(name) + "$closures" : name,
                named.cid == objects.profile.cids.clazz);
      }
    }
    active.remove(ref);
    owners.put(ref, parent);
    return parent;
  }

  private Namespace namespace(Namespace parent, String name, boolean clazz)
      throws InvalidInputException, DuplicateNameException {
    return ghidart.listing.DartNamespaces.namespace(program, parent, name, clazz, SourceType.ANALYSIS);
  }

  private void label(Address address, String name, Namespace parent) throws InvalidInputException {
    var primary = program.getSymbolTable().getPrimarySymbol(address);
    if (primary != null && primary.getSource() == SourceType.USER_DEFINED) return;
    program.getSymbolTable().createLabel(address, clean(name), parent, SourceType.ANALYSIS);
  }

  private Address identity(int ref) { return anchor.add((long) ref * 8); }

  private String string(int ref, String fallback) {
    String value = objects.string(ref);
    return value == null ? fallback : value;
  }

  private static String clean(String value) {
    return ghidart.listing.DartNamespaces.clean(value);
  }

  private static String fnName(String value) {
    return ghidart.listing.DartNamespaces.functionName(value);
  }

  private static String preview(String value) {
    String text = value.replace("\\", "\\\\").replace("\n", "\\n").replace("\r", "\\r").replace("\0", "\\0");
    return "\"" + text.substring(0, Math.min(100, text.length())) + (text.length() > 100 ? "…" : "") + "\"";
  }

  private void splitWriteBarrierWrappers(Address target, Namespace parent)
      throws InvalidInputException, DuplicateNameException, CircularDependencyException {
    Address base = program.getImageBase();
    ghidart.importer.DartCodeIndex.CodeUnit unit = null;
    for (var candidate : snapshot.units()) {
      if (candidate.primaryEntry() != null && base.add(candidate.primaryEntry()).equals(target)) {
        unit = candidate;
        break;
      }
    }
    if (unit == null) return;
    Address start = base.add(unit.start());
    Address end = base.add(unit.end() - 1);
    var wrappers = ghidart.analysis.DartStubContracts.writeBarrierWrappers(program, start, end);
    if (wrappers.isEmpty() || !wrappers.getFirst().entry().equals(target)) return;
    var fm = program.getFunctionManager();
    var outer = fm.getFunctionAt(target);
    if (outer == null || outer.getSymbol().getSource() != SourceType.ANALYSIS) return;
    var payload = new ghidra.program.model.address.AddressSet(start, end);
    for (var it = fm.getFunctionsOverlapping(payload); it.hasNext();) {
      var overlapping = it.next();
      if (overlapping.getSymbol().getSource() == SourceType.USER_DEFINED
          || overlapping.getSymbol().getSource() == SourceType.IMPORTED) return;
    }
    var seeds = new ghidra.program.model.address.AddressSet();
    for (var w : wrappers) {
      if (program.getListing().getInstructionAt(w.entry()) == null) seeds.add(w.entry());
    }
    if (!seeds.isEmpty()) {
      var cmd = new ghidra.app.cmd.disassemble.DisassembleCommand(seeds, payload, true);
      cmd.enableCodeAnalysis(false);
      cmd.applyTo(program, monitor);
    }
    var first = wrappers.getFirst();
    String outerName = outer.getName();
    var firstBody = new ghidra.program.model.address.AddressSet(first.entry(), first.end());
    try {
      outer.setBody(firstBody);
    } catch (ghidra.program.database.function.OverlappingFunctionException e) {
      return;
    }
    String firstName = clean("write_barrier_wrapper_" + first.register());
    outer.setParentNamespace(parent);
    if (!outerName.equals(firstName)) {
      outer.setName(firstName, SourceType.ANALYSIS);
      label(first.entry(), outerName, parent);
    }
    comment(first.entry(), "Dart WriteBarrierWrapper for " + first.register()
        + " (calls THR+0x" + Long.toHexString(first.threadOffset()) + ")");
    ghidart.analysis.DartStubContracts.applyWriteBarrierPrototype(program, outer, first.register());
    for (int i = 1; i < wrappers.size(); i++) {
      var w = wrappers.get(i);
      String name = clean("write_barrier_wrapper_" + w.register());
      var body = new ghidra.program.model.address.AddressSet(w.entry(), w.end());
      var sub = fm.getFunctionAt(w.entry());
      if (sub == null) {
        try {
          sub = fm.createFunction(name, parent, w.entry(), body, SourceType.ANALYSIS);
        } catch (ghidra.program.database.function.OverlappingFunctionException e) {
          continue;
        }
      } else if (sub.getSymbol().getSource() == SourceType.ANALYSIS) {
        try {
          sub.setBody(body);
          sub.setParentNamespace(parent);
          sub.setName(name, SourceType.ANALYSIS);
        } catch (ghidra.program.database.function.OverlappingFunctionException e) {
          continue;
        }
      }
      if (sub != null) {
        comment(w.entry(), "Dart WriteBarrierWrapper for " + w.register()
            + " (calls THR+0x" + Long.toHexString(w.threadOffset()) + ")");
        ghidart.analysis.DartStubContracts.applyWriteBarrierPrototype(program, sub, w.register());
      }
    }
  }

  /** Name unowned, unrooted isolate stubs (such as SuspendState trampolines)
   * when their exact instruction bytes uniquely match a named Runtime::vm stub
   * in the same program. Never guesses across ambiguous byte matches.
   */
  private void matchVmStubCopies() throws CancelledException, InvalidInputException,
      DuplicateNameException, CircularDependencyException {
    Namespace runtime = program.getSymbolTable().getNamespace("Runtime", root);
    Namespace vmScope = runtime == null ? null : program.getSymbolTable().getNamespace("vm", runtime);
    if (vmScope == null) return;
    var vmByBytes = new HashMap<java.nio.ByteBuffer, String>();
    var symTab = program.getSymbolTable();
    for (var sym : symTab.getSymbols(vmScope)) {
      monitor.checkCancelled();
      if (sym.getSymbolType() != ghidra.program.model.symbol.SymbolType.FUNCTION) continue;
      if (sym.getSource() != SourceType.ANALYSIS || !sym.getName().startsWith("Stub_")) continue;
      var fn = program.getFunctionManager().getFunctionAt(sym.getAddress());
      if (fn == null) continue;
      // Reject payloads shared by multiple distinct VM stub names.
      int stubAliases = 0;
      for (var atAddr : symTab.getSymbols(fn.getEntryPoint())) {
        if (atAddr.getParentNamespace().equals(vmScope) && atAddr.getName().startsWith("Stub_")) {
          stubAliases++;
        }
      }
      byte[] bytes = stubSpanBytes(fn);
      if (bytes == null) continue;
      var key = java.nio.ByteBuffer.wrap(bytes);
      if (stubAliases != 1) vmByBytes.put(key, "");
      else vmByBytes.merge(key, sym.getName(), (a, b) -> "");
    }
    if (vmByBytes.isEmpty()) return;
    Namespace unresolved = ghidart.listing.DartNamespaces.findNamespace(program, root, "Unresolved");
    Namespace unresolvedScope = ghidart.listing.DartNamespaces.findNamespace(program, unresolved, snapshot.scope());
    if (unresolvedScope == null) return;
    var matches = new java.util.LinkedHashMap<ghidra.program.model.listing.Function, String>();
    var nameCounts = new HashMap<String, Integer>();
    for (var code : objects.codes) {
      monitor.checkCancelled();
      if (code.ownerRef > 1 || !"Null".equals(objects.ownerKindByCodeSlot.get(code.clusterIndex))) continue;
      var fn = snapshot.codeTarget(code).map(program.getFunctionManager()::getFunctionAt).orElse(null);
      if (fn == null || fn.getSymbol().getSource() != SourceType.ANALYSIS) continue;
      if (!fn.getParentNamespace().equals(unresolvedScope)) continue;
      String generated = "dart_" + Long.toUnsignedString(fn.getEntryPoint().subtract(program.getImageBase()), 16);
      if (!fn.getName().equals(generated)) continue;
      byte[] bytes = stubSpanBytes(fn);
      if (bytes == null) continue;
      String stubName = vmByBytes.get(java.nio.ByteBuffer.wrap(bytes));
      if (stubName == null || stubName.isEmpty()) continue;
      matches.put(fn, stubName);
      nameCounts.merge(stubName, 1, Integer::sum);
    }
    if (matches.isEmpty()) return;
    Namespace runtimeScope = namespace(namespace(root, "Runtime", false), snapshot.scope(), false);
    for (var entry : matches.entrySet()) {
      if (nameCounts.get(entry.getValue()) != 1) continue;
      var fn = entry.getKey();
      fn.setParentNamespace(runtimeScope);
      fn.setName(entry.getValue(), SourceType.ANALYSIS);
    }
  }

  private byte[] stubSpanBytes(ghidra.program.model.listing.Function fn) {
    var body = fn.getBody();
    if (body == null || body.isEmpty() || !fn.getEntryPoint().equals(body.getMinAddress())) return null;
    long len = body.getMaxAddress().subtract(body.getMinAddress()) + 1;
    if (len <= 0 || len > 16384) return null;
    var span = new ghidra.program.model.address.AddressSet(body.getMinAddress(), body.getMaxAddress());
    for (var it = program.getFunctionManager().getFunctionsOverlapping(span); it.hasNext();) {
      if (!it.next().equals(fn)) return null;
    }
    byte[] bytes = new byte[(int) len];
    try {
      if (program.getMemory().getBytes(body.getMinAddress(), bytes) != bytes.length) return null;
      return bytes;
    } catch (ghidra.program.model.mem.MemoryAccessException e) {
      return null;
    }
  }

  private void comment(Address address, String text) {
    String old = program.getListing().getComment(CommentType.EOL, address);
    if (old == null || old.equals(text)) program.getListing().setComment(address, CommentType.EOL, text);
  }
}
