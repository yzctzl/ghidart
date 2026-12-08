package ghidart.snapshot;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import ghidart.importer.B4aImporter;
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
  public record Relation(String role, Address target, DartObjectGraph.Link edge) {
    public Relation(String role, Address target) { this(role, target, null); }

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
      issues.add("ABI not prepared: Dart > Analyze Current Function recovers arguments and returns.");
    }
    var labels = program.getSymbolTable().getSymbols(function.getBody(), SymbolType.LABEL, true);
    for (var it = labels; it.hasNext();) {
      var symbol = it.next();
      String name = symbol.getName();
      if (!name.startsWith("entry_catch_") && !name.startsWith("entry_exception_")) continue;
      issues.add("Exception entry " + symbol.getAddress()
          + ": VM exception dispatch; F5 from the primary entry can omit this path.");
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

  public static List<Record> records(Program program, Address address) {
    var records = new ArrayList<Record>();
    for (String source : List.of("ghidart.L2.objects.v1", B4aImporter.FACTS)) {
      var map = program.getUsrPropertyManager().getStringPropertyMap(source);
      String raw = map == null ? null : map.getString(address);
      if (raw != null) records.add(new Record(address, source,
          JsonParser.parseString(raw).getAsJsonObject()));
    }
    return List.copyOf(records);
  }

  /** Immediate relationships only: a query does not traverse the whole graph. */
  public static List<Relation> relations(Program program, Address address) {
    var result = new LinkedHashSet<Relation>();
    for (var edge : DartObjectGraph.from(program, address)) {
      result.add(new Relation("object", edge.getToAddress(), edge));
    }
    for (var edge : DartObjectGraph.to(program, address)) {
      result.add(new Relation("used by", edge.getFromAddress(), edge));
    }
    for (var ref : program.getReferenceManager().getReferencesFrom(address)) {
      if (ref.isMemoryReference()) result.add(new Relation("XREF " + ref.getReferenceType(), ref.getToAddress()));
    }
    for (var ref : program.getReferenceManager().getReferencesTo(address)) {
      if (ref.isMemoryReference()) result.add(new Relation("XREF from " + ref.getReferenceType(), ref.getFromAddress()));
    }
    Address slot = DartSlotViews.forRecord(program, address);
    if (slot != null) result.add(new Relation("pool slot record", slot));
    return List.copyOf(result);
  }

  /** Search retained L2 record kinds. records() also reads imported L3 facts.
   * Explicit searches serve scripts and MCP; analyzers build one index.
   */
  public static List<Record> find(Program program, String kind, String name,
      TaskMonitor monitor) throws CancelledException {
    var result = new ArrayList<Record>();
    var map = program.getUsrPropertyManager().getStringPropertyMap("ghidart.L2.objects.v1");
    if (map == null) return List.of();
    for (var it = map.getPropertyIterator(); it.hasNext();) {
      monitor.checkCancelled();
      Address at = it.next();
      String raw = map.getString(at);
      if (kind != null && !raw.contains("\"" + kind + "\"")) continue;
      var value = JsonParser.parseString(raw).getAsJsonObject();
      if (kind != null && (!value.has("kind") || !kind.equals(value.get("kind").getAsString()))) continue;
      if (name != null && (!value.has("name") || !name.equals(value.get("name").getAsString()))) continue;
      result.add(new Record(at, "ghidart.L2.objects.v1", value));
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

    private Index(Program program) { this.program = program; }

    public static Index read(Program program, TaskMonitor monitor) throws CancelledException {
      var index = new Index(program);
      for (var record : find(program, "DispatchCodeIndex", null, monitor)) {
        var value = record.value();
        if (!value.has("target")) continue;
        String name = value.get("name").getAsString();
        if (!name.startsWith("dispatch[") || !name.endsWith("]")) continue;
        Address target = program.getAddressFactory().getAddress(value.get("target").getAsString());
        if (target == null || program.getFunctionManager().getFunctionAt(target) == null) continue;
        var block = program.getMemory().getBlock(record.address());
        Address scope = block == null ? record.address().getNewAddress(record.address().getOffset() & ~0xffffffffL)
            : block.getStart();
        long slot = Long.parseLong(name.substring(9, name.length() - 1));
        index.dispatch.computeIfAbsent(scope, key -> new LinkedHashMap<>()).put(slot, target);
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
