package ghidart.analysis;

import com.google.gson.Gson;
import ghidart.analysis.DartValueAnalyzer.CallInput;
import ghidart.analysis.DartValueAnalyzer.ObjectUse;
import ghidart.analysis.DartValueAnalyzer.ReturnValue;
import ghidart.analysis.DartValueAnalyzer.SavedValues;
import ghidart.analysis.DartValueAnalyzer.Use;
import ghidart.analysis.DartValueAnalyzer.ValueFlow;
import ghidart.analysis.DartValueAnalyzer.ValueSource;
import ghidart.analysis.DartValueAnalyzer.ValueStatus;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.LocalVariableImpl;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.VariableStorage;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.util.StringPropertyMap;
import ghidra.util.exception.DuplicateNameException;
import ghidra.util.exception.InvalidInputException;
import java.util.ArrayList;
import java.util.List;

/** Owns the two v1 function properties and the native changes made for one function.
 * A summary can supply call/return evidence without publishing any names or links.
 * Only a completed full pass has an object-use row (possibly an empty array).
 */
final class DartFunctionFacts implements AutoCloseable {
  static final String PROPERTY = "ghidart.machineValueUses.v1";
  private static final String OBJECT_USES = "ghidart.L2.valueSemantics.v1";
  private static final String ABI_PREPARED = "ghidart.L1.abiPrepared";
  private static final Gson JSON = new Gson();

  record Link(String from, String to, String kind) {}
  private record Named(long symbol, String name, long type, long hash, int firstUse, String storage) {}
  private record Facts(List<Use> uses, List<Link> links, List<Named> names,
      List<ValueFlow> flows, List<CallInput> calls, List<ReturnValue> returns) {}

  private final Program program;
  private final Function function;
  private final List<Link> owned = new ArrayList<>();
  private final List<Named> names = new ArrayList<>();
  private boolean callOverrideInstalled;
  private boolean published;

  DartFunctionFacts(Program program, Function function) {
    this.program = program;
    this.function = function;
  }

  private static StringPropertyMap property(Program program, String key) {
    var manager = program.getUsrPropertyManager();
    var property = manager.getStringPropertyMap(key);
    if (property != null) return property;
    try {
      return manager.createStringPropertyMap(key);
    } catch (DuplicateNameException e) {
      throw new IllegalStateException(e);
    }
  }

  static List<ObjectUse> objectUses(Program program, Function function) {
    var property = program.getUsrPropertyManager().getStringPropertyMap(OBJECT_USES);
    String json = property == null ? null : property.getString(function.getEntryPoint());
    return json == null ? List.of() : List.of(JSON.fromJson(json, ObjectUse[].class));
  }

  // Only a full pass owns object uses and native presentation. A summary
  // can be rebuilt with its caller; do not invalidate a separately analyzed
  // callee or a prototype supplied by another analyzer.
  // Older databases stamped proved return types (e.g. void on Dart setters)
  // with SourceType.ANALYSIS before Parameter ID had ever run; allow one ABI
  // pass on those 0-param functions while preserving unrelated signatures.
  static boolean needsPreparation(Program program, Function function) {
    var manager = program.getUsrPropertyManager();
    var facts = manager.getStringPropertyMap(PROPERTY);
    var full = manager.getStringPropertyMap(OBJECT_USES);
    var entry = function.getEntryPoint();
    if (full != null && full.hasProperty(entry)) return false;
    if (function.getSignatureSource() == SourceType.DEFAULT
        || (facts != null && facts.hasProperty(entry))) return true;
    var prepared = manager.getVoidPropertyMap(ABI_PREPARED);
    if (prepared != null && prepared.hasProperty(entry)) return false;
    if (function.getSignatureSource() != SourceType.ANALYSIS) return false;
    if ("__thiscall".equals(function.getCallingConventionName())) return true;
    if (function.getReturn().getVariableStorage().isVoidStorage()
        && DartThreadCalls.callsSuspendInit(program, function)) return true;
    return function.getParameterCount() == 0
        && DartStubContracts.hasProvedReturn(program, function);
  }

  static void markAbiPrepared(Program program, Function function) {
    var manager = program.getUsrPropertyManager();
    var prepared = manager.getVoidPropertyMap(ABI_PREPARED);
    if (prepared == null) {
      try {
        prepared = manager.createVoidPropertyMap(ABI_PREPARED);
      } catch (DuplicateNameException e) {
        throw new IllegalStateException(e);
      }
    }
    prepared.add(function.getEntryPoint());
  }

  static SavedValues values(Program program, Function function) {
    var row = read(program, function);
    if (row == null) return new SavedValues(List.of(), List.of(), List.of(), List.of(), ValueStatus.NONE);
    var objects = program.getUsrPropertyManager().getStringPropertyMap(OBJECT_USES);
    return new SavedValues(List.copyOf(row.uses()), List.copyOf(row.flows()),
        List.copyOf(row.calls()), List.copyOf(row.returns()),
        objects != null && objects.hasProperty(function.getEntryPoint()) ? ValueStatus.FULL
            : row.calls().isEmpty() && row.returns().isEmpty() ? ValueStatus.NONE : ValueStatus.SUMMARY);
  }

  static void saveSummary(Program program, Function function, List<CallInput> calls,
      List<ReturnValue> returns) {
    var old = read(program, function);
    var row = old == null
        ? new Facts(List.of(), List.of(), List.of(), List.of(), calls, returns)
        : new Facts(old.uses(), old.links(), old.names(), old.flows(), calls, returns);
    property(program, PROPERTY).add(function.getEntryPoint(), JSON.toJson(row));
  }

  void publish(List<Use> uses, List<ValueFlow> flows, List<CallInput> calls,
      List<ReturnValue> returns, List<ObjectUse> objects) {
    var entry = function.getEntryPoint();
    var row = new Facts(uses, owned, names, flows, calls, returns);
    property(program, PROPERTY).add(entry, JSON.toJson(row));
    property(program, OBJECT_USES).add(entry, JSON.toJson(objects));
    published = true;
  }

  @Override
  public void close() {
    // A cancelled analysis can still commit its transaction. Keep the exact
    // undo list, but do not advertise unfinished SSA as a usable summary.
    if (!published && (!owned.isEmpty() || !names.isEmpty())) {
      var row = new Facts(List.of(), owned, names, List.of(), List.of(), List.of());
      property(program, PROPERTY).add(function.getEntryPoint(), JSON.toJson(row));
    }
  }

  private static Facts read(Program program, Function function) {
    var property = program.getUsrPropertyManager().getStringPropertyMap(PROPERTY);
    String raw = property == null ? null : property.getString(function.getEntryPoint());
    if (raw == null) return null;
    var facts = JSON.fromJson(raw, Facts.class);
    if (facts == null || facts.uses() == null || facts.links() == null) {
      throw new IllegalStateException("Invalid machine-value ownership at " + function.getEntryPoint());
    }
    var flows = facts.flows() == null ? List.<ValueFlow>of() : facts.flows();
    var calls = facts.calls() == null ? List.<CallInput>of() : facts.calls();
    if (facts.returns() == null) {
      // Old records predate branch-alternative tracking. Do not silently give
      // their sources the stronger meaning of a freshly analysed SSA value.
      flows = flows.stream().map(flow -> new ValueFlow(flow.site(), flow.base(),
          flow.offset(), flow.width(), possibleSources(flow.sources()))).toList();
      calls = calls.stream().map(call -> new CallInput(call.site(), call.input(),
          call.width(), call.expression(), possibleSources(call.sources()))).toList();
    }
    return new Facts(facts.uses(), facts.links(), facts.names() == null ? List.of() : facts.names(),
        flows, calls, facts.returns() == null ? List.of() : facts.returns());
  }

  private static List<ValueSource> possibleSources(List<ValueSource> sources) {
    return sources.stream().map(source -> new ValueSource(source.kind(), source.site(),
        source.detail(), true)).toList();
  }

  /** A saved return expression is valid only for the same physical signature. */
  static String contract(Function function) {
    var parts = new ArrayList<String>();
    parts.add(function.getCallingConventionName());
    parts.add(function.getReturn().getVariableStorage().getSerializationString());
    for (var parameter : function.getParameters())
      parts.add(parameter.getVariableStorage().getSerializationString());
    return String.join(";", parts);
  }

  static void invalidate(Program program, Function function) {
    // Generated types and locals must both be gone before ABI recovery.
    DartTypeContracts.restore(function);
    DartThreadCalls.clearDispatch(program, function);
    clear(program, function);
  }

  private static void clear(Program program, Function function) {
    var semantics = program.getUsrPropertyManager().getStringPropertyMap(OBJECT_USES);
    if (semantics != null) semantics.remove(function.getEntryPoint());
    var facts = read(program, function);
    if (facts == null) return;
    for (var owned : facts.names()) {
      for (var local : function.getLocalVariables()) {
        if (local.getSymbol().getID() == owned.symbol()
            && local.getSymbol().getSource() == SourceType.ANALYSIS
            && local.getName().equals(owned.name())
            && program.getDataTypeManager().getID(local.getDataType()) == owned.type()
            && local.getFirstUseOffset() == owned.firstUse()
            && (owned.storage() != null
                ? owned.storage().equals(local.getVariableStorage().getSerializationString())
                : local.getVariableStorage().isHashStorage()
                    && local.getFirstStorageVarnode().getOffset() == owned.hash())) {
          function.removeVariable(local);
        }
      }
    }
    for (var link : facts.links()) {
      removeLink(program, link);
    }
    program.getUsrPropertyManager().getStringPropertyMap(PROPERTY).remove(function.getEntryPoint());
  }

  private static void removeLink(Program program, Link link) {
    var addresses = program.getAddressFactory();
    var references = program.getReferenceManager();
    Address from = addresses.getAddress(link.from());
    Address to = addresses.getAddress(link.to());
    if (ghidart.snapshot.DartObjectGraph.isIdentity(program, to)) {
      ghidart.snapshot.DartObjectGraph.unlink(program, from, to, referenceType(link));
    }
    var reference = references.getReference(from, to, -1);
    if (reference != null && reference.getSource() == SourceType.ANALYSIS
        && reference.getReferenceType().equals(referenceType(link))) {
      references.delete(reference);
    }
  }

  private static RefType referenceType(Link link) {
    return switch (link.kind()) {
      case "call" -> RefType.COMPUTED_CALL;
      case "call-override" -> RefType.CALL_OVERRIDE_UNCONDITIONAL;
      case "read" -> RefType.READ;
      case "write" -> RefType.WRITE;
      case "declaration" -> RefType.DATA;
      default -> throw new IllegalStateException("Invalid machine-value reference kind");
    };
  }

  int link(List<Link> links) {
    var references = program.getReferenceManager();
    int added = 0;
    for (var link : links) {
      Address from = program.getAddressFactory().getAddress(link.from());
      Address to = program.getAddressFactory().getAddress(link.to());
      var type = referenceType(link);
      if (ghidart.snapshot.DartObjectGraph.isIdentity(program, to)) {
        boolean exists = ghidart.snapshot.DartObjectGraph.from(program, from).stream()
            .anyMatch(edge -> edge.getToAddress().equals(to) && edge.getReferenceType() == type);
        if (!exists) {
          ghidart.snapshot.DartObjectGraph.link(program, from, to, type);
          owned.add(link);
          added++;
        }
        continue;
      }
      boolean existing = false;
      for (var reference : references.getReferencesFrom(from)) {
        existing |= reference.getToAddress().equals(to);
        if (type == RefType.CALL_OVERRIDE_UNCONDITIONAL
            && (reference.getReferenceType() == RefType.CALL_OVERRIDE_UNCONDITIONAL
                || (reference.getSource() == SourceType.USER_DEFINED
                    && reference.getReferenceType().isCall()))) {
          existing = true;
        }
      }
      if (existing) continue;
      references.addMemoryReference(from, to, type, SourceType.ANALYSIS, -1);
      if (type == RefType.CALL_OVERRIDE_UNCONDITIONAL) callOverrideInstalled = true;
      owned.add(link);
      added++;
    }
    return added;
  }

  boolean hasCallOverride() {
    return callOverrideInstalled;
  }

  /** Roll back all links installed by this writer so far (never touches pre-existing or user refs). */
  int revokeOwnedLinks() {
    int count = owned.size();
    for (var link : owned) {
      removeLink(program, link);
    }
    owned.clear();
    callOverrideInstalled = false;
    return count;
  }

  // A register local with firstUse at its defining op splits a merged
  // HighVariable without changing the input or another use of the same register.
  static boolean canSplitTypedLocal(Varnode node) {
    var op = node.getDef();
    if (!node.isRegister() || node.getSize() != 8 || op == null
        || node.getHigh() instanceof ghidra.program.model.pcode.HighParam
        || node.getHigh() instanceof ghidra.program.model.pcode.HighGlobal) return false;
    int code = op.getOpcode();
    return code == ghidra.program.model.pcode.PcodeOp.CALL
        || code == ghidra.program.model.pcode.PcodeOp.CALLIND
        || code == ghidra.program.model.pcode.PcodeOp.LOAD
        || code == ghidra.program.model.pcode.PcodeOp.INT_ADD;
  }

  static boolean indirectResult(Varnode node) {
    var op = node.getDef();
    return node.isRegister() && node.getSize() == 8 && op != null
        && !(node.getHigh() instanceof ghidra.program.model.pcode.HighParam)
        && !(node.getHigh() instanceof ghidra.program.model.pcode.HighGlobal)
        && op.getOpcode() == ghidra.program.model.pcode.PcodeOp.CALLIND;
  }

  boolean name(ghidra.program.model.pcode.HighFunction high, Varnode value, String preferred,
      ghidra.program.model.data.DataType provedType) {
    return name(high, value, preferred, provedType, false);
  }

  boolean name(ghidra.program.model.pcode.HighFunction high, Varnode value, String preferred,
      ghidra.program.model.data.DataType provedType, boolean needsSplit) {
    if (value == null || value.isInput()) return false;
    int width = value.getSize();
    if (width != 1 && width != 2 && width != 4 && width != 8) return false;
    if (value.getHigh() instanceof ghidra.program.model.pcode.HighParam
        || value.getHigh() instanceof ghidra.program.model.pcode.HighGlobal) return false;
    try {
      var variable = value.getHigh();
      if (variable == null) return false;
      boolean split = provedType != null && needsSplit && canSplitTypedLocal(value);
      // Merged locals need a whole-variable type proof from DartObjectUses.
      // A single load-site name alone must never name unrelated SSA definitions.
      if (!split && variable.getInstances().length != 1
          && (provedType == null || variable.getSymbol() == null)) return false;
      // Respect Ghidra's native storage for uniform HighLocals (including
      // stack-spilled locals). When splitting a mixed-type HighVariable or
      // typing an implied HighOther, use Ghidra's DynamicHash HASH_SPACE
      // storage instead of raw register storage so the decompiler never
      // coalesces unrelated earlier register definitions into this symbol.
      var symbol = variable.getSymbol();
      VariableStorage storage;
      ghidra.program.model.address.Address defined;
      boolean isolateHash = provedType != null && high != null
          && (split || symbol == null);
      if (isolateHash) {
        var dhash = new ghidra.program.model.pcode.DynamicHash(value, high);
        if (dhash.getHash() == 0 || dhash.getAddress() == null) return false;
        storage = new VariableStorage(program,
            ghidra.program.model.address.AddressSpace.HASH_SPACE.getAddress(dhash.getHash()),
            value.getSize());
        defined = dhash.getAddress();
      } else if (symbol != null) {
        symbol.resolveStorage();
        storage = symbol.getStorage();
        defined = symbol.getPCAddress();
      } else {
        if (!value.isRegister() || value.getDef() == null) return false;
        storage = new VariableStorage(program, value.getAddress(), value.getSize());
        defined = value.getDef().getSeqnum().getTarget();
      }
      if (storage.isUnassignedStorage() || storage.size() != value.getSize()) return false;
      int firstUse = defined == null ? 0 : (int) defined.subtract(function.getEntryPoint());
      for (var local : function.getLocalVariables()) {
        if (!local.getVariableStorage().equals(storage)) continue;
        // Distinct proved locals can reuse a register at different PCs (e.g.
        // two consecutive call results). Never displace a user-owned local.
        boolean separateLocal = split || (provedType != null && storage.isRegisterStorage());
        if (!separateLocal
            || local.getFirstUseOffset() == firstUse
            || names.stream().noneMatch(n -> n.symbol() == local.getSymbol().getID())) return false;
      }
      String name = preferred;
      for (int suffix = 1; program.getSymbolTable().getVariableSymbol(name, function) != null;
          suffix++) name = preferred + "_" + suffix;
      var type = provedType != null ? provedType
          : variable.getDataType();
      if (type == null || type.getLength() != value.getSize()) {
        type = ghidra.program.model.data.Undefined.getUndefinedDataType(value.getSize());
      }
      // Undefined locals remain implied expressions in native C even when a
      // database name exists. For a named word load, expose its physical bits;
      // signed operations still introduce their own casts. This is not an
      // inferred Dart object type or a runtime value substitution.
      if (value.getSize() == 8 && ghidra.program.model.data.Undefined.isUndefined(type)) {
        type = ghidra.program.model.data.UnsignedLongLongDataType.dataType;
      }
      var local = function.addLocalVariable(new LocalVariableImpl(name, firstUse,
          type, storage, program), SourceType.ANALYSIS);
      names.add(new Named(local.getSymbol().getID(), name,
          program.getDataTypeManager().getID(local.getDataType()),
          storage.isHashStorage() ? storage.getFirstVarnode().getOffset() : 0, firstUse,
          storage.getSerializationString()));
      return true;
    } catch (InvalidInputException | DuplicateNameException e) {
      return false;
    }
  }

  /** Pin an unlocked reused stack slot that holds mixed Dart object types to a
   * neutral 8-byte word so a typed class pointer written to one live range does
   * not bleed backwards onto unrelated live ranges sharing the same spill slot.
   */
  boolean guardMixedStackLocal(ghidra.program.model.pcode.HighSymbol symbol) {
    if (symbol == null || symbol.isParameter() || symbol.isGlobal() || symbol.getSize() != 8) {
      return false;
    }
    var storage = symbol.getStorage();
    if (storage == null || !storage.isStackStorage() || storage.getStackOffset() >= 0) return false;
    for (var existing : function.getLocalVariables()) {
      if (existing.getVariableStorage().equals(storage)) return false;
    }
    String base = "local_" + Long.toHexString(-storage.getStackOffset());
    String name = base;
    for (int suffix = 1; program.getSymbolTable().getVariableSymbol(name, function) != null;
        suffix++) name = base + "_" + suffix;
    try {
      var local = function.addLocalVariable(new LocalVariableImpl(name, 0,
          ghidra.program.model.data.UnsignedLongLongDataType.dataType, storage, program),
          SourceType.ANALYSIS);
      names.add(new Named(local.getSymbol().getID(), name,
          program.getDataTypeManager().getID(local.getDataType()),
          0, 0, storage.getSerializationString()));
      return true;
    } catch (InvalidInputException | DuplicateNameException e) {
      return false;
    }
  }

  /** Type an ambient pinned Dart register (such as THR or GDT) locally when
   * referenced as an input in {@code high}, without touching user definitions.
   */
  boolean typeAmbientRegister(ghidra.program.model.pcode.HighFunction high,
      ghidra.program.model.lang.Register register, ghidra.program.model.data.DataType type) {
    if (high == null || register == null || type == null || type.getLength() != register.getMinimumByteSize()) {
      return false;
    }
    boolean referenced = false;
    for (var it = high.getPcodeOps(); it.hasNext() && !referenced;) {
      var op = it.next();
      for (var input : op.getInputs()) {
        if (input.isInput() && input.getSize() == register.getMinimumByteSize()
            && input.getAddress().equals(register.getAddress())) {
          referenced = true;
          break;
        }
      }
    }
    if (!referenced) return false;
    var local = DartThreadAnalyzer.attachAmbientRegister(program, function, register, type);
    if (local == null) return false;
    names.add(new Named(local.getSymbol().getID(), local.getName(),
        program.getDataTypeManager().getID(local.getDataType()), 0, 0,
        local.getVariableStorage().getSerializationString()));
    return true;
  }

}
