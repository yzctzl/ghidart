import ghidart.analysis.DartValueAnalyzer;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.script.GhidraScript;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.listing.Function;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Set;

/** Check both the stored evidence and native output on fixtures/dispatch.dart. */
public class VerifyDartDispatch extends GhidraScript {
  @Override
  protected void run() throws Exception {
    var fetch = new HashSet<Function>();
    var create = new HashSet<Function>();
    Function chained = null;
    Function root = null;
    for (var f : currentProgram.getFunctionManager().getFunctions(true)) {
      if (!f.getName(true).contains("dispatch.dart::")) continue;
      if (f.getName().equals("localNested")) root = f;
      if (f.getName().equals("chained")) chained = f;
      if (f.getName().equals("fetch")) fetch.add(f);
      if (f.getName().equals("create")) create.add(f);
    }
    if (root == null || chained == null || fetch.size() != 2 || create.size() != 2)
      throw new AssertionError("Rebuild the fixture from tests/fixtures/dispatch.dart");
    for (int pass = 0; pass < 2; pass++) {
      verify(root, fetch, Set.of());
      verify(chained, fetch, create);
    }
    println("DISPATCH_PASS " + root.getEntryPoint());
  }

  private void verify(Function caller, Set<Function> fetch, Set<Function> create) throws Exception {
    var log = new MessageLog();
    if (!new DartValueAnalyzer().analyzeFunction(currentProgram, caller, monitor, log))
      throw new AssertionError(log.toString());
    var facts = DartValueAnalyzer.savedValues(currentProgram, caller);
    var sites = new HashMap<String, Set<Function>>();
    for (var use : facts.uses()) {
      if (!use.kind().equals("call-target") || use.origin() != null) continue;
      sites.computeIfAbsent(use.site(), k -> new HashSet<>()).add(getFunctionAt(toAddr(use.value())));
    }
    var called = caller.getCalledFunctions(monitor);
    if (sites.size() != (create.isEmpty() ? 1 : 2) || !sites.containsValue(fetch)
        || !create.isEmpty() && !sites.containsValue(create)
        || !called.containsAll(fetch) || !called.containsAll(create))
      throw new AssertionError("Incorrect dispatch targets: " + sites);
    String site = sites.entrySet().stream().filter(e -> e.getValue().equals(fetch))
        .findFirst().orElseThrow().getKey();
    // The receiver is already an explicit input on this call. Recovery must
    // restore the other shared inputs without injecting a second receiver.
    var forwarded = facts.calls().stream()
        .filter(c -> c.site().equals(site) && c.input() >= 0).toList();
    if (forwarded.size() != 2
        || forwarded.stream().noneMatch(c -> c.input() == 0 && c.width() == 8))
      throw new AssertionError("Duplicate or missing receiver at " + site + " " + forwarded);
    if (!create.isEmpty()) {
      String createSite = sites.entrySet().stream().filter(e -> e.getValue().equals(create))
          .findFirst().orElseThrow().getKey();
      var receiver = facts.calls().stream()
          .filter(c -> c.site().equals(createSite) && c.input() >= 0).toList();
      if (receiver.size() != 1 || receiver.get(0).input() != 0 || receiver.get(0).width() != 8)
        throw new AssertionError("Missing shared receiver at " + createSite + " " + receiver);
    }
    // The direct forward narrows to SIL or W2. Across create(), the
    // compiler can spill and reload the entire tagged argument instead.
    int flagWidth = currentProgram.getLanguage().getProcessor().toString().equals("x86") ? 1 : 4;
    if (facts.calls().stream().noneMatch(
        c -> c.site().equals(site) && c.input() == 1
            && (c.width() == flagWidth || !create.isEmpty() && c.width() == 8)
            && c.expression().contains("arg[1]")))
      throw new AssertionError("Missing forwarded flag at " + site + " " + facts.calls());
    var dc = new DecompInterface();
    try {
      if (!dc.openProgram(currentProgram)) throw new AssertionError(dc.getLastMessage());
      var result = dc.decompileFunction(caller, 20, monitor);
      if (!result.decompileCompleted()) throw new AssertionError(result.getErrorMessage());
      var code = result.getDecompiledFunction().getC();
      println(code);
      if (caller.getParameterCount() != 2 || code.contains("extraout_") || !code.contains("->text")
          || create.isEmpty() && (!code.contains("->slot")
              || !code.replaceAll("\\s+", "").contains("," + caller.getParameter(1).getName() + ");")))
        throw new AssertionError("Missing argument or returned field: " + code);
      if (!create.isEmpty()) {
        String normalized = code.replaceAll("\\s+", "");
        int call = normalized.indexOf("])(");
        if (call < 0 || normalized.charAt(call + 3) == ')')
          throw new AssertionError("Receiver missing from create dispatch call: " + code);
      }
    } finally {
      dc.dispose();
    }
  }
}
