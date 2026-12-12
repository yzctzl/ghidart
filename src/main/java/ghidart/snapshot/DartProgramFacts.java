package ghidart.snapshot;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import ghidart.importer.B4aFacts;
import ghidart.listing.DartSlotViews;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.SymbolType;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;

/** Read the existing database from UI, scripts or analyzers without decoding its
 * private property schema. Records describe serialized identities, not live heap
 * addresses. An index is local to one analysis; it never survives database edits.
 */
public final class DartProgramFacts {
  private DartProgramFacts() {}

  public record Record(Address address, String source, JsonObject value) {}
  /** Resolve semantic labels only for displayed rows. A shared object can have
   * hundreds of thousands of users; listing its edges must not decode each one.
   */
  public record Relation(String role, Address target, DartObjectGraph.Link edge,
      RelationKind kind, boolean alsoWrites) {
    public Relation(String role, Address target) {
      this(role, target, null, RelationKind.OBJECT, false);
    }

    public Relation(String role, Address target, DartObjectGraph.Link edge) {
      this(role, target, edge, edge == null ? null : edge.getReferenceType());
    }

    private Relation(String role, Address target, DartObjectGraph.Link edge,
        ghidra.program.model.symbol.RefType type) {
      this(role, target, edge, category(type), type != null && type.isRead() && type.isWrite());
    }

    private Relation(RelationKind kind, String role, Address target) {
      this(role, target, null, kind, false);
    }

    public String description(Program program) {
      return edge == null ? role : role + ": " + DartObjectGraph.relation(program, edge);
    }
  }

  /** Report facts that affect reading F5, without inventing exception edges.
   * A serialized catch entry need not have an ordinary machine branch to it.
   * A label alone must not imply that the decompiler has analyzed that path.
   */
  public static List<String> functionIssues(Program program,
      Function function) {
    var issues = new ArrayList<String>();
    if (function.getSignatureSource() == SourceType.DEFAULT) {
      issues.add("ABI not prepared: Dart > Analyze Functions... recovers arguments and returns.");
    }
    for (var entry : entries(program, function)) {
      if (!entry.roles().contains("exception") && !entry.roles().contains("catch")) continue;
      issues.add("Exception entry " + entry.address()
          + ": VM exception dispatch; F5 from the primary entry can omit this path. "
          + "Dart > Browse Dart Records opens its navigation links.");
    }
    for (var it = program.getListing().getInstructions(function.getBody(), true); it.hasNext();) {
      var instruction = it.next();
      if (instruction.getFlowType().isJump() && instruction.getFlowType().isComputed()
          && instruction.getFlows().length == 0) {
        issues.add("Unresolved indirect jump at " + instruction.getAddress()
            + ": control flow and inferred signature may be incomplete.");
      }
    }
    return List.copyOf(issues);
  }

  public record Entry(Address address, java.util.Set<String> roles) {}

  /** Entry identity survives renames. Labels only upgrade pre-fact databases. */
  public static List<Entry> entries(Program program, Function function) {
    var result = new java.util.TreeMap<Address, java.util.Set<String>>();
    result.put(function.getEntryPoint(), new LinkedHashSet<>(List.of("primary")));
    var map = program.getUsrPropertyManager().getStringPropertyMap("ghidart.codeEntries");
    if (map != null) {
      for (var it = map.getPropertyIterator(function.getBody()); it.hasNext();) {
        Address at = it.next();
        result.computeIfAbsent(at, key -> new LinkedHashSet<>()).addAll(List.of(map.getString(at).split(",")));
      }
    }
    for (var label : program.getSymbolTable().getSymbols(function.getBody(), SymbolType.LABEL, true)) {
      if (result.containsKey(label.getAddress())) continue;
      String name = label.getName();
      if (name.startsWith("entry_catch_") || name.startsWith("entry_exception_")
          || name.startsWith("dart_catch_entry_")) {
        result.put(label.getAddress(), java.util.Set.of("exception"));
      }
    }
    return result.entrySet().stream().map(e -> new Entry(e.getKey(), java.util.Set.copyOf(e.getValue()))).toList();
  }

  public static List<Record> records(Program program, Address address) {
    var records = new ArrayList<Record>();
    for (String source : List.of(DartObjectGraph.FACTS, B4aFacts.FACTS)) {
      var map = program.getUsrPropertyManager().getStringPropertyMap(source);
      String raw = map == null ? null : map.getString(address);
      if (raw != null) records.add(new Record(address, source,
          JsonParser.parseString(raw).getAsJsonObject()));
    }
    return List.copyOf(records);
  }

  /** Initial pool objects at an instruction, a named PP slot or its record.
   * Follow only proved reads and slot-value edges, never incoming users or the
   * entire object graph. A Field here is a declaration, not its current value.
   */
  public static List<Record> poolValues(Program program, Address address) {
    var slots = new LinkedHashSet<Address>();
    slots.add(address);
    for (var edge : DartObjectGraph.from(program, address)) {
      if (edge.getReferenceType().isRead()) slots.add(edge.getToAddress());
    }
    for (var ref : program.getReferenceManager().getReferencesFrom(address)) {
      if (ref.getReferenceType().isRead()) slots.add(ref.getToAddress());
    }
    for (var at : List.copyOf(slots)) {
      Address record = DartObjectGraph.slotPeer(program, at);
      if (record != null) slots.add(record);
    }
    var values = new LinkedHashMap<String, Record>();
    for (var slot : slots) {
      if (records(program, slot).stream().noneMatch(record -> record.value().has("poolRef"))) continue;
      for (var edge : DartObjectGraph.from(program, slot)) {
        if (edge.getReferenceType() != ghidra.program.model.symbol.RefType.DATA) continue;
        for (var record : records(program, edge.getToAddress())) {
          values.putIfAbsent(record.source() + ":" + record.address(), record);
        }
      }
    }
    return List.copyOf(values.values());
  }

  /** One read-only query for script/MCP consumers. Addresses are navigation
   * coordinates, not heap pointers. Relations are explicitly paged; initial
   * objects use the same bounded traversal as the native Dart Records panel.
   */
  public static JsonObject inspect(Program program, Address address, int offset, int limit) {
    var page = relations(program, address, RelationKind.ALL, false, offset, limit);
    var result = new JsonObject();
    result.addProperty("address", address.toString());
    result.addProperty("description", DartObjectGraph.describe(program, address));
    var summaries = new com.google.gson.JsonArray();
    DartSlotViews.at(program, address).forEach(summaries::add);
    result.add("slotSummaries", summaries);
    var own = new com.google.gson.JsonArray();
    var initial = new com.google.gson.JsonArray();
    for (var record : records(program, address)) own.add(jsonRecord(program, record));
    for (var record : poolValues(program, address)) initial.add(jsonRecord(program, record));
    result.add("records", own);
    result.add("initialPoolObjects", initial);
    result.add("serializedReferences", referenceValues(program, address, offset, limit));
    var rows = new com.google.gson.JsonArray();
    for (var row : page.rows()) {
      var value = new JsonObject();
      value.addProperty("relation", row.description(program));
      value.addProperty("address", row.target().toString());
      value.addProperty("description", DartObjectGraph.describe(program, row.target()));
      rows.add(value);
    }
    result.add("relations", rows);
    result.addProperty("totalRelations", page.matched());
    result.addProperty("nextOffset", offset + rows.size() < page.matched() ? offset + rows.size() : -1);
    var function = program.getFunctionManager().getFunctionContaining(address);
    var issues = new com.google.gson.JsonArray();
    if (function != null) functionIssues(program, function).forEach(issues::add);
    result.add("functionIssues", issues);
    var saved = function == null ? null : ghidart.analysis.DartValueAnalyzer.savedValues(program, function);
    var uses = new com.google.gson.JsonArray();
    var objectUses = new com.google.gson.JsonArray();
    var gson = new com.google.gson.Gson();
    if (function != null) {
      for (var use : saved.uses()) {
        if (use.site().equals(address.toString())) uses.add(gson.toJsonTree(use));
      }
      for (var use : ghidart.analysis.DartValueAnalyzer.objectUses(program, function)) {
        if (!use.site().equals(address.toString())) continue;
        var value = gson.toJsonTree(use).getAsJsonObject();
        Address declaration = program.getAddressFactory().getAddress(use.declaration());
        if (declaration != null) value.addProperty("description", DartObjectGraph.describe(program, declaration));
        objectUses.add(value);
      }
    }
    var calls = new com.google.gson.JsonArray();
    var flows = new com.google.gson.JsonArray();
    if (function != null) {
      for (var call : saved.calls()) {
        if (!call.site().equals(address.toString())) continue;
        var context = gson.toJsonTree(call).getAsJsonObject();
        var origins = new com.google.gson.JsonArray();
        for (var source : call.sources()) {
          if (source.site().isEmpty()) continue;
          Address at = program.getAddressFactory().getAddress(source.site());
          if (at == null) continue;
          for (var record : poolValues(program, at)) {
            var origin = jsonRecord(program, record);
            origin.addProperty("useSite", source.site());
            origin.addProperty("conditional", source.conditional());
            origins.add(origin);
          }
        }
        context.add("initialPoolSources", origins);
        context.add("sourceFacts", valueSources(program, call.sources()));
        context.add("valueExpression", valueExpression(program, function, call.tree()));
        calls.add(context);
      }
      for (var flow : saved.flows()) {
        if (!flow.site().equals(address.toString())) continue;
        var value = gson.toJsonTree(flow).getAsJsonObject();
        value.add("sourceFacts", valueSources(program, flow.sources()));
        flows.add(value);
      }
    }
    result.add("callInputs", calls);
    result.add("callTargets", callTargets(program, address));
    var returns = new com.google.gson.JsonArray();
    if (function != null) {
      for (var returned : saved.returns()) {
        if (!returned.site().equals(address.toString()) && !address.equals(function.getEntryPoint())) continue;
        var value = gson.toJsonTree(returned).getAsJsonObject();
        value.add("sourceFacts", valueSources(program, returned.sources()));
        value.add("valueExpression", valueExpression(program, function, returned.tree()));
        returns.add(value);
      }
    }
    result.add("returnValues", returns);
    result.add("valueFlows", flows);
    result.add("machineUses", uses);
    result.add("objectUses", objectUses);
    return result;
  }

  /** Join saved SSA sources with existing instruction facts. A declaration
   * at the same instruction describes a use, not the loaded object's exact CID.
   * Calls are static database targets. Structured return expressions can bind
   * physical arguments, but are never asserted to be current runtime values.
   */
  public static com.google.gson.JsonArray valueSources(Program program,
      List<ghidart.analysis.DartValueAnalyzer.ValueSource> sources) {
    var rows = new com.google.gson.JsonArray();
    var gson = new com.google.gson.Gson();
    for (var source : sources) {
      var row = gson.toJsonTree(source).getAsJsonObject();
      Address at = source.site().isEmpty() ? null
          : program.getAddressFactory().getAddress(source.site());
      if (at != null) {
        var function = program.getFunctionManager().getFunctionContaining(at);
        if (function != null) row.addProperty("function", function.getEntryPoint().toString());
        var declarations = new com.google.gson.JsonArray();
        if (function != null) {
          for (var use : ghidart.analysis.DartValueAnalyzer.objectUses(program, function)) {
            if (!use.site().equals(source.site())) continue;
            if (!use.kind().equals("field-read") && !use.kind().equals("receiver-input")
                && !use.kind().equals("allocation") && !use.kind().equals("call-result")
                && !use.kind().equals("string-read")) continue;
            var declaration = gson.toJsonTree(use).getAsJsonObject();
            Address identity = program.getAddressFactory().getAddress(use.declaration());
            if (identity != null) declaration.addProperty("description", DartObjectGraph.describe(program, identity));
            declarations.add(declaration);
          }
        }
        row.add("instructionObjects", declarations);
        if (!declarations.isEmpty()) row.addProperty("association", "same instruction; not runtime object identity");
        if (source.kind().equals("call result")) row.add("callTargets", callTargets(program, at));
      }
      rows.add(row);
    }
    return rows;
  }

  /** Only existing call references count as targets. Missing return facts mean
   * not analysed/unknown, never void. This query does not launch decompilation.
   */
  public static com.google.gson.JsonArray callTargets(Program program, Address site) {
    return callTargets(program, site, Map.of(), new LinkedHashSet<>(), 0, new int[] {512});
  }

  /** Resolve only saved expressions. This is a query, not another decompiler or
   * a snapshot evaluator. Caller expressions are bound structurally to physical
   * callee parameters; LOAD remains a read at the time of that call, never a
   * current heap value. Bounds and cycles are visible unknowns.
   */
  public static JsonObject valueExpression(Program program, Function function,
      ghidart.analysis.DartValueAnalyzer.ValueExpression expression) {
    return expand(program, function, expression, Map.of(), new LinkedHashSet<>(), 0, new int[] {512});
  }

  private static com.google.gson.JsonArray callTargets(Program program, Address site,
      Map<Integer, JsonObject> outer, java.util.Set<String> active, int depth, int[] budget) {
    var targets = new LinkedHashSet<Address>();
    for (var ref : program.getReferenceManager().getReferencesFrom(site)) {
      if (ref.getReferenceType().isCall()) targets.add(ref.getToAddress());
    }
    var rows = new com.google.gson.JsonArray();
    var gson = new com.google.gson.Gson();
    var caller = program.getFunctionManager().getFunctionContaining(site);
    var saved = caller == null ? List.<ghidart.analysis.DartValueAnalyzer.CallInput>of()
        : ghidart.analysis.DartValueAnalyzer.callInputs(program, caller).stream()
            .filter(input -> input.site().equals(site.toString())).toList();
    var inputs = saved.stream().filter(input -> input.input() >= 0).toList();
    var signatures = saved.stream().filter(input -> input.input() == -1).toList();
    for (var target : targets) {
      var row = new JsonObject();
      row.addProperty("address", target.toString());
      row.addProperty("description", DartObjectGraph.describe(program, target));
      row.addProperty("evidence", "static call reference");
      row.addProperty("alternative", targets.size() > 1);
      var function = program.getFunctionManager().getFunctionAt(target);
      // A call-site helper model may intentionally expose no result even
      // when ordinary analysis of the stub body inferred saved machine state.
      // Such internal returns are not values available to this caller.
      boolean noResult = ghidart.analysis.DartValueAnalyzer.callHasNoResult(program, caller, site);
      var returns = function == null || noResult
          ? List.<ghidart.analysis.DartValueAnalyzer.ReturnValue>of()
          : ghidart.analysis.DartValueAnalyzer.returnValues(program, function);
      var returnedRows = new com.google.gson.JsonArray();
      String key = site + "->" + target;
      boolean entered = depth < 4 && budget[0] > 0 && active.add(key);
      var bindings = new LinkedHashMap<Integer, JsonObject>();
      String contract = function == null ? null : ghidart.analysis.DartValueAnalyzer.contract(function);
      boolean bindable = entered && function != null && inputs.size() == function.getParameterCount()
          && signatures.size() == 1 && java.util.Objects.equals(contract, signatures.get(0).contract());
      if (bindable) for (var input : inputs) {
        if (input.tree() == null || !java.util.Objects.equals(contract, input.contract())
            || input.input() >= function.getParameterCount()
            || input.width() != function.getParameter(input.input()).getLength()) {
          bindable = false;
          break;
        }
      }
      if (inputs.stream().map(input -> input.input()).distinct().count() != inputs.size()) bindable = false;
      if (bindable) for (var input : inputs)
        bindings.put(input.input(), expand(program, caller, input.tree(), outer, active, depth + 1, budget));
      for (var returned : returns) {
        var value = gson.toJsonTree(returned).getAsJsonObject();
        boolean current = returned.tree() != null && java.util.Objects.equals(contract, returned.contract());
        if (entered && current && bindable) {
          value.add("boundExpression", expand(program, function, returned.tree(), bindings, active, depth + 1, budget));
        }
        value.addProperty("bindingState", !entered ? "call expansion limit or cycle"
            : !current ? "return expression absent or contract changed"
            : !bindable ? "call arguments absent or contract mismatch" : "physical arguments bound");
        returnedRows.add(value);
      }
      if (entered) active.remove(key);
      row.add("returnValues", returnedRows);
      row.addProperty("returnState", noResult ? "effective call contract has no result"
          : returns.isEmpty() ? "no saved return evidence" : "saved SSA return evidence");
      rows.add(row);
    }
    return rows;
  }

  private static JsonObject expand(Program program, Function function,
      ghidart.analysis.DartValueAnalyzer.ValueExpression expression, Map<Integer, JsonObject> bindings,
      java.util.Set<String> active, int depth, int[] budget) {
    var row = new JsonObject();
    if (expression == null || --budget[0] < 0) {
      row.addProperty("kind", "unknown");
      row.addProperty("display", expression == null ? "no saved expression" : "expression expansion limit");
      return row;
    }
    row.addProperty("kind", expression.kind());
    row.addProperty("width", expression.width());
    row.addProperty("site", expression.site());
    row.addProperty("value", expression.value());
    if (expression.kind().equals("parameter") && function != null) {
      int separator = expression.value().indexOf(':');
      int ordinal = Integer.parseInt(expression.value().substring(0, separator));
      String storage = expression.value().substring(separator + 1);
      var parameter = function.getParameter(ordinal);
      if (parameter != null && parameter.getLength() == expression.width()
          && parameter.getVariableStorage().getSerializationString().equals(storage)
          && bindings.containsKey(ordinal)) {
        var bound = bindings.get(ordinal).deepCopy();
        bound.addProperty("boundParameter", ordinal);
        return bound;
      }
    }
    var children = new com.google.gson.JsonArray();
    var descriptions = new ArrayList<String>();
    for (var input : expression.inputs()) {
      var child = expand(program, function, input, bindings, active, depth, budget);
      children.add(child);
      descriptions.add(child.get("display").getAsString());
    }
    row.add("inputs", children);
    String display = expression.value();
    if (expression.kind().equals("parameter")) display = "arg[" + expression.value().split(":", 2)[0] + "]";
    if (expression.kind().equals("input")) {
      Address address = program.getAddressFactory().getAddress(expression.value());
      var register = address == null ? null : program.getRegister(address, expression.width());
      display = register == null ? "input@" + expression.value() : register.getName();
    }
    if (expression.kind().equals("unknown")) display = "unknown(" + expression.value() + ")";
    if (expression.kind().equals("operation") || expression.kind().equals("alternatives"))
      display = expression.value() + expression.width() + "(" + String.join(", ", descriptions) + ")";
    if (expression.kind().equals("stored"))
      display = "stored@" + expression.site() + "(" + String.join(", ", descriptions) + ")";
    if (expression.kind().equals("load")) {
      String spaceName = descriptions.get(0);
      var spaceNode = expression.inputs().get(0);
      if (spaceNode.kind().equals("constant")) {
        var space = program.getAddressFactory().getAddressSpace((int) Long.parseUnsignedLong(spaceNode.value().substring(2), 16));
        if (space != null) spaceName = space.getName();
      }
      display = "read" + expression.width() + "[" + spaceName + "](" + descriptions.get(1) + ")@" + expression.site();
      row.addProperty("meaning", "memory read at this execution point; not a snapshot value");
      if (children.size() == 2) row.add("addressExpression", children.get(1));
    }
    if (expression.kind().equals("call")) {
      Address site = program.getAddressFactory().getAddress(expression.site());
      var targets = callTargets(program, site, bindings, active, depth, budget);
      row.add("callTargets", targets);
      var alternatives = new ArrayList<String>();
      for (var target : targets) for (var returned : target.getAsJsonObject().getAsJsonArray("returnValues")) {
        var value = returned.getAsJsonObject();
        alternatives.add(value.has("boundExpression")
            ? value.getAsJsonObject("boundExpression").get("display").getAsString() : "unknown return");
      }
      for (var target : targets) if (target.getAsJsonObject().getAsJsonArray("returnValues").isEmpty())
        alternatives.add("unknown return");
      display = "result@" + expression.site();
      // Multiple targets/returns remain explicit alternatives, even if some
      // are missing evidence. A known branch cannot hide an unknown branch.
      if (!alternatives.isEmpty()) display += " {" + String.join(" | ", alternatives) + "}";
    }
    row.addProperty("display", display);
    return row;
  }

  /** Ordered serialized references, including duplicates. Graph edges alone
   * cannot represent repeated array values or their positions. These are wire
   * reference positions, not guessed Array indices or runtime field offsets.
   */
  public static JsonObject referenceValues(Program program, Address address, int offset, int limit) {
    if (offset < 0 || limit < 1 || limit > 1000) throw new IllegalArgumentException("Invalid reference page");
    var result = new JsonObject();
    var rows = new com.google.gson.JsonArray();
    int total = 0;
    for (var record : records(program, address)) {
      var serialized = record.value().getAsJsonObject("serialized");
      if (serialized == null || !serialized.has("references")) continue;
      var references = serialized.getAsJsonArray("references");
      total = references.size();
      int self = serialized.get("refId").getAsInt();
      for (int i = offset; i < total && rows.size() < limit; i++) {
        int ref = references.get(i).getAsInt();
        var row = new JsonObject();
        row.addProperty("position", i);
        row.addProperty("refId", ref);
        // The decoder's identity coordinates are scope-local refId * 8.
        Address target = address.add(((long) ref - self) * 8);
        var targetRecords = records(program, target);
        if (!targetRecords.isEmpty()) {
          row.addProperty("address", target.toString());
          row.addProperty("description", DartObjectGraph.describe(program, target));
          for (var value : targetRecords) {
            if (value.value().has("integer")) row.add("integer", value.value().get("integer"));
          }
        }
        rows.add(row);
      }
      break;
    }
    result.add("rows", rows);
    result.addProperty("total", total);
    result.addProperty("nextOffset", offset + rows.size() < total ? offset + rows.size() : -1);
    return result;
  }

  private static JsonObject jsonRecord(Program program, Record record) {
    var value = new JsonObject();
    value.addProperty("address", record.address().toString());
    value.addProperty("description", DartObjectGraph.describe(program, record.address()));
    value.addProperty("source", record.source());
    value.add("value", record.value());
    return value;
  }

  /** Immediate relationships only: a query does not traverse the whole graph. */
  public static List<Relation> relations(Program program, Address address) {
    var result = new LinkedHashSet<Relation>();
    var function = program.getFunctionManager().getFunctionContaining(address);
    if (function != null && !function.getEntryPoint().equals(address)) {
      result.add(new Relation("containing function", function.getEntryPoint()));
    }
    if (function != null && function.getEntryPoint().equals(address)) {
      for (var entry : entries(program, function)) {
        result.add(new Relation(RelationKind.ENTRY, "entry " + String.join(", ", new java.util.TreeSet<>(entry.roles())), entry.address()));
      }
    }
    for (var edge : DartObjectGraph.from(program, address)) {
      result.add(new Relation("object", edge.getToAddress(), edge));
    }
    for (var edge : DartObjectGraph.to(program, address)) {
      result.add(new Relation("used by", edge.getFromAddress(), edge));
    }
    for (var ref : program.getReferenceManager().getReferencesFrom(address)) {
      if (ref.isMemoryReference()) result.add(new Relation("XREF " + ref.getReferenceType(), ref.getToAddress(), null, ref.getReferenceType()));
    }
    for (var ref : program.getReferenceManager().getReferencesTo(address)) {
      if (ref.isMemoryReference()) result.add(new Relation("XREF from " + ref.getReferenceType(), ref.getFromAddress(), null, ref.getReferenceType()));
    }
    if (function != null) {
      var saved = ghidart.analysis.DartValueAnalyzer.savedValues(program, function);
      for (var flow : saved.flows()) {
        if (!function.getEntryPoint().equals(address) && !flow.site().equals(address.toString())) continue;
        Address site = program.getAddressFactory().getAddress(flow.site());
        if (!site.equals(address)) result.add(new Relation(RelationKind.WRITE, "WRITE " + flow.base()
            + " + 0x" + Long.toHexString(flow.offset()) + " (" + flow.width() + " bytes)", site));
        else for (var source : flow.sources()) {
          if (source.site().isEmpty() || source.site().equals(flow.site())) continue;
          Address from = program.getAddressFactory().getAddress(source.site());
          result.add(new Relation((source.conditional() ? "possible value source: " : "value source: ") + source.kind(), from));
        }
      }
      for (var call : saved.calls()) {
        Address site = program.getAddressFactory().getAddress(call.site());
        if (function.getEntryPoint().equals(address) && !site.equals(address))
          result.add(new Relation(RelationKind.CALL, "CALL inputs", site));
        if (site.equals(address)) sourceRelations(program, result, address, RelationKind.CALL,
            call.input() < 0 ? "CALL target" : "CALL input " + call.input(), call.sources());
      }
      for (var returned : saved.returns()) {
        Address site = program.getAddressFactory().getAddress(returned.site());
        if (function.getEntryPoint().equals(address) && !site.equals(address))
          result.add(new Relation("returned value", site));
        if (site.equals(address)) sourceRelations(program, result, address, RelationKind.OBJECT, "return", returned.sources());
      }
    }
    Address slot = DartObjectGraph.slotPeer(program, address);
    if (slot != null) result.add(new Relation("pool slot record", slot));
    return List.copyOf(result);
  }

  private static void sourceRelations(Program program, java.util.Set<Relation> result,
      Address selected, RelationKind kind, String role, List<ghidart.analysis.DartValueAnalyzer.ValueSource> sources) {
    for (var source : sources) {
      if (source.site().isEmpty()) continue;
      Address from = program.getAddressFactory().getAddress(source.site());
      if (from != null && !from.equals(selected))
        result.add(new Relation(kind, (source.conditional() ? "possible " : "")
            + role + " source: " + source.kind(), from));
    }
  }

  /** Saved physical write provenance, shared by the UI and script/MCP callers. */
  public static List<ghidart.analysis.DartValueAnalyzer.ValueFlow> valueFlows(Program program, Address address) {
    var function = program.getFunctionManager().getFunctionContaining(address);
    if (function == null) return List.of();
    var flows = ghidart.analysis.DartValueAnalyzer.flows(program, function);
    return function.getEntryPoint().equals(address) ? flows
        : flows.stream().filter(flow -> flow.site().equals(address.toString())).toList();
  }

  public enum RelationKind { ALL, READ, WRITE, CALL, ENTRY, OBJECT }
  public record RelationPage(List<Relation> rows, int total, int matched, Map<String, Integer> counts) {}

  /** Bound the returned data, not the stored graph. Grouping keeps one real use
   * per role/function; callers can expand that function without losing sites.
   * The original unbounded method remains available for explicit full exports.
   */
  public static RelationPage relations(Program program, Address address, RelationKind kind,
      boolean byFunction, int offset, int limit) {
    if (offset < 0 || limit < 1 || limit > 1000) throw new IllegalArgumentException("Invalid relation page");
    var all = relations(program, address);
    var counts = new LinkedHashMap<String, Integer>();
    record Group(String role, Address address) {}
    var selected = new LinkedHashMap<Group, Relation>();
    var repeats = new LinkedHashMap<Group, Integer>();
    for (var row : all) {
      RelationKind category = row.kind();
      counts.merge(category.name(), 1, Integer::sum);
      if (row.alsoWrites()) counts.merge(RelationKind.WRITE.name(), 1, Integer::sum);
      if (kind != RelationKind.ALL && category != kind && !(kind == RelationKind.WRITE && row.alsoWrites())) continue;
      var function = byFunction && category != RelationKind.ENTRY
          ? program.getFunctionManager().getFunctionContaining(row.target()) : null;
      var key = new Group(row.role(), function == null ? row.target() : function.getEntryPoint());
      selected.putIfAbsent(key, row);
      repeats.merge(key, 1, Integer::sum);
    }
    var rows = new ArrayList<Relation>();
    int index = 0;
    for (var entry : selected.entrySet()) {
      if (index++ < offset || rows.size() >= limit) continue;
      var row = entry.getValue();
      int n = repeats.get(entry.getKey());
      rows.add(n == 1 ? row : new Relation(row.role() + " (" + n + " sites in function)", row.target(),
          row.edge(), row.kind(), row.alsoWrites()));
    }
    return new RelationPage(List.copyOf(rows), all.size(), selected.size(), Map.copyOf(counts));
  }

  private static RelationKind category(ghidra.program.model.symbol.RefType type) {
    if (type == null) return RelationKind.OBJECT;
    if (type.isRead()) return RelationKind.READ;
    if (type.isWrite()) return RelationKind.WRITE;
    if (type.isCall()) return RelationKind.CALL;
    return RelationKind.OBJECT;
  }

  /** Search retained L2 record kinds. records() also reads imported L3 facts.
   * Explicit searches serve scripts and MCP; analyzers build one index.
   */
  public static List<Record> find(Program program, String kind, String name,
      TaskMonitor monitor) throws CancelledException {
    var result = new ArrayList<Record>();
    var map = program.getUsrPropertyManager().getStringPropertyMap(DartObjectGraph.FACTS);
    if (map == null) return List.of();
    for (var it = map.getPropertyIterator(); it.hasNext();) {
      monitor.checkCancelled();
      Address at = it.next();
      String raw = map.getString(at);
      if (kind != null && !raw.contains("\"" + kind + "\"")) continue;
      var value = JsonParser.parseString(raw).getAsJsonObject();
      if (kind != null && (!value.has("kind") || !kind.equals(value.get("kind").getAsString()))) continue;
      if (name != null && (!value.has("name") || !name.equals(value.get("name").getAsString()))) continue;
      result.add(new Record(at, DartObjectGraph.FACTS, value));
    }
    return List.copyOf(result);
  }

  /** Table lookups stay within the Code's snapshot scope. Inherited or deferred
   * scopes may disagree, so an unscoped lookup is allowed only for one table.
   * Values are static snapshot targets, not predictions of a patched process.
   */
  public static final class Index {
    private final Program program;
    private final Map<Address, Map<Long, Address>> dispatch = new LinkedHashMap<>();
    private final Map<Address, java.util.Set<Long>> conflicts = new LinkedHashMap<>();

    private Index(Program program) { this.program = program; }

    public static Index read(Program program, TaskMonitor monitor) throws CancelledException {
      var index = new Index(program);
      var facts = program.getUsrPropertyManager().getStringPropertyMap(DartObjectGraph.FACTS);
      if (facts == null) return index;
      monitor.setMessage("Indexing Dart dispatch targets");
      for (var it = facts.getPropertyIterator(); it.hasNext();) {
        monitor.checkCancelled();
        Address address = it.next();
        String raw = facts.getString(address);
        if (!raw.contains("\"DispatchCodeIndex\"")) continue;
        var value = JsonParser.parseString(raw).getAsJsonObject();
        if (!value.has("kind") || !"DispatchCodeIndex".equals(value.get("kind").getAsString())) continue;
        long slot;
        if (value.has("index")) {
          slot = value.get("index").getAsLong();
        } else {
          // Older databases stored the table position only in the display label.
          String name = value.get("name").getAsString();
          if (!name.startsWith("dispatch[") || !name.endsWith("]")) continue;
          slot = Long.parseLong(name.substring(9, name.length() - 1));
        }
        Address target = value.has("target")
            ? program.getAddressFactory().getAddress(value.get("target").getAsString()) : null;
        var block = program.getMemory().getBlock(address);
        Address scope = block == null ? address.getNewAddress(address.getOffset() & ~0xffffffffL)
            : block.getStart();
        var table = index.dispatch.computeIfAbsent(scope, key -> new LinkedHashMap<>());
        var rejected = index.conflicts.computeIfAbsent(scope, key -> new java.util.HashSet<>());
        if (rejected.contains(slot)) continue;
        if (target == null || program.getFunctionManager().getFunctionAt(target) == null) {
          table.remove(slot);
          rejected.add(slot);
          continue;
        }
        Address previous = table.putIfAbsent(slot, target);
        if (previous != null && !previous.equals(target)) {
          table.remove(slot);
          rejected.add(slot);
        }
      }
      return index;
    }

    public Address dispatchTarget(Address site, long index) {
      var function = program.getFunctionManager().getFunctionContaining(site);
      if (function != null) {
        var scopes = new LinkedHashSet<Address>();
        for (var edge : DartObjectGraph.to(program, function.getEntryPoint())) {
          for (var record : records(program, edge.getFromAddress())) {
            if (!record.value().has("kind") || !record.value().get("kind").getAsString().equals("Code")) continue;
            var block = program.getMemory().getBlock(record.address());
            Address scope = block == null ? record.address().getNewAddress(record.address().getOffset() & ~0xffffffffL)
                : block.getStart();
            scopes.add(scope);
          }
        }
        if (scopes.size() == 1) {
          var table = dispatch.get(scopes.iterator().next());
          return table == null ? null : table.get(index);
        }
        if (!scopes.isEmpty()) return null;
      }
      return dispatch.size() == 1 ? dispatch.values().iterator().next().get(index) : null;
    }
  }
}
