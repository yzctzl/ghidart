package ghidart.snapshot;

import com.google.gson.JsonParser;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;

/** Table lookups stay within the Code's snapshot scope. Inherited or deferred
 * scopes may disagree, so an unscoped lookup is allowed only for one table.
 * Values are static snapshot targets, not predictions of a patched process.
 */
public final class DartDispatchTable {
  private final Program program;
  private final Map<Address, Map<Long, Address>> dispatch = new LinkedHashMap<>();
  private final Map<Address, java.util.Set<Long>> conflicts = new LinkedHashMap<>();

  private DartDispatchTable(Program program) { this.program = program; }

  public static DartDispatchTable read(Program program, TaskMonitor monitor) throws CancelledException {
    monitor.setMessage("Indexing Dart dispatch targets");
    return read(program, monitor, (address, record) -> {});
  }

  /** The selected-function index needs the same records. Stream them once,
   * keeping the independent script lookup free of class and instance indexes. */
  public static DartDispatchTable read(Program program, TaskMonitor monitor,
      java.util.function.BiConsumer<Address, String> visit) throws CancelledException {
    var index = new DartDispatchTable(program);
    var facts = program.getUsrPropertyManager().getStringPropertyMap(DartObjectGraph.FACTS);
    if (facts == null) return index;
    for (var it = facts.getPropertyIterator(); it.hasNext();) {
      monitor.checkCancelled();
      Address address = it.next();
      String raw = facts.getString(address);
      visit.accept(address, raw);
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
      Address scope = index.scopeOf(address);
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

  private Address scopeOf(Address address) {
    var block = program.getMemory().getBlock(address);
    return block == null ? address.getNewAddress(address.getOffset() & ~0xffffffffL)
        : block.getStart();
  }

  public int classIdBits() {
    return DartSnapshotAnalyzer.classIdBits(program);
  }

  public Address dispatchTarget(Address site, long index) {
    var table = tableFor(site);
    return table == null ? null : table.get(index);
  }

  /** Scope key for the dispatch table active at {@code site}, or {@code null} if ambiguous/absent. */
  public Address tableScope(Address site) {
    var function = program.getFunctionManager().getFunctionContaining(site);
    if (function != null) {
      var scopes = new LinkedHashSet<Address>();
      for (var edge : DartObjectGraph.to(program, function.getEntryPoint())) {
        Address address = edge.getFromAddress();
        for (var value : DartObjectGraph.recordsAt(program, address).values()) {
          if (value.has("kind") && "Code".equals(value.get("kind").getAsString())) {
            scopes.add(scopeOf(address));
          }
        }
      }
      if (scopes.size() == 1) return scopes.iterator().next();
      if (!scopes.isEmpty()) return null;
    }
    return dispatch.size() == 1 ? dispatch.keySet().iterator().next() : null;
  }

  /** Scoped read-only dispatch table (slot -> Code entry) for {@code site}, or {@code null}. */
  public Map<Long, Address> tableFor(Address site) {
    Address scope = tableScope(site);
    return scope == null ? null : dispatch.get(scope);
  }
}
