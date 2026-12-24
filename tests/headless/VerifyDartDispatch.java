import ghidart.analysis.DartValueAnalyzer;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.script.GhidraScript;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.listing.Function;
import ghidra.program.model.pcode.PcodeOp;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Set;

/** Check both the stored evidence and native output on fixtures/dispatch.dart. */
public class VerifyDartDispatch extends GhidraScript {
  @Override
  protected void run() throws Exception {
    var numeric = new HashMap<String, Function>();
    var fetch = new HashSet<Function>();
    var create = new HashSet<Function>();
    Function chained = null;
    Function root = null;
    for (var f : currentProgram.getFunctionManager().getFunctions(true)) {
      if (!f.getName(true).contains("dispatch.dart::")) continue;
      if (Set.of("price", "cost", "width").contains(f.getName())) numeric.put(f.getName(), f);
      if (f.getName().equals("localNested")) root = f;
      if (f.getName().equals("chained")) chained = f;
      if (f.getName().equals("fetch")) fetch.add(f);
      if (f.getName().equals("create")) create.add(f);
    }
    if (numeric.size() != 3 || root == null || chained == null || fetch.size() != 2 || create.size() != 2)
      throw new AssertionError("Rebuild the fixture from tests/fixtures/dispatch.dart");
    for (int pass = 0; pass < 2; pass++) {
      verify(root, fetch, Set.of());
      verify(chained, fetch, create);
      verifyResult(numeric.get("price"), 3, PcodeOp.FLOAT_ADD);
      verifyResult(numeric.get("cost"), 2, PcodeOp.FLOAT_MULT);
      verifyResult(numeric.get("width"), 2, PcodeOp.SUBPIECE);
    }
    println("DISPATCH_PASS " + root.getEntryPoint());
  }

  private void verifyResult(Function caller, int inputs, int consumer) throws Exception {
    var log = new MessageLog();
    if (!new DartValueAnalyzer().analyzeFunction(currentProgram, caller, monitor, log))
      throw new AssertionError(log.toString());
    var dc = new DecompInterface();
    try {
      if (!dc.openProgram(currentProgram)) throw new AssertionError(dc.getLastMessage());
      var result = dc.decompileFunction(caller, 20, monitor);
      if (!result.decompileCompleted()) throw new AssertionError(result.getErrorMessage());
      var code = result.getDecompiledFunction().getC();
      println(code);
      if (code.contains("extraout_") || caller.getParameterCount() != inputs)
        throw new AssertionError("Lost dispatch input or output: " + code);
      // Trace the actual SSA edge. Merely losing extraout can also mean
      // that the decompiler discarded the operation using the result.
      for (var it = result.getHighFunction().getPcodeOps(); it.hasNext();) {
        var call = it.next();
        if (call.getOpcode() != PcodeOp.CALLIND || call.getNumInputs() != inputs + 1
            || call.getOutput() == null) continue;
        var offsets = new HashSet<Long>();
        for (var uses = call.getOutput().getDescendants(); uses.hasNext();) {
          var op = uses.next();
          if (op.getOpcode() != consumer) continue;
          if (consumer != PcodeOp.SUBPIECE && call.getOutput().getSize() == 8) return;
          if (consumer == PcodeOp.SUBPIECE && call.getOutput().getSize() == 16
              && op.getOutput().getSize() == 8) offsets.add(op.getInput(1).getOffset());
        }
        if (offsets.equals(Set.of(0L, 8L))) return;
      }
      throw new AssertionError("Missing dispatch result consumption: " + code);
    } finally {
      dc.dispose();
    }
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
        if (!code.contains("/* GDT: create */"))
          throw new AssertionError("Missing GDT: create comment: " + code);
      }
      if (!code.contains("/* GDT: fetch */"))
        throw new AssertionError("Missing GDT: fetch comment: " + code);
      if (facts.calls().stream().noneMatch(c -> c.site().equals(site) && c.input() == -1
          && c.sources().stream().anyMatch(s -> "dispatch method".equals(s.kind())
              && "fetch".equals(s.detail()))))
        throw new AssertionError("Missing dispatch method source for fetch at " + site);
      // Verify invalidation cleanly revokes owned GDT comments while preserving user comments.
      var siteAddr = toAddr(site);
      String preBefore = currentProgram.getListing().getComment(
          ghidra.program.model.listing.CommentType.PRE, siteAddr);
      if (!"GDT: fetch".equals(preBefore))
        throw new AssertionError("Expected PRE comment 'GDT: fetch', got: " + preBefore);
      DartValueAnalyzer.invalidate(currentProgram, caller);
      String preAfterInvalidate = currentProgram.getListing().getComment(
          ghidra.program.model.listing.CommentType.PRE, siteAddr);
      if (preAfterInvalidate != null)
        throw new AssertionError("Invalidate did not revoke owned GDT comment: " + preAfterInvalidate);
      currentProgram.getListing().setComment(siteAddr,
          ghidra.program.model.listing.CommentType.PRE, "user note");
      if (!new DartValueAnalyzer().analyzeFunction(currentProgram, caller, monitor, log))
        throw new AssertionError(log.toString());
      String preAfterUserEdit = currentProgram.getListing().getComment(
          ghidra.program.model.listing.CommentType.PRE, siteAddr);
      if (!"user note".equals(preAfterUserEdit))
        throw new AssertionError("Re-analysis overwrote user PRE comment: " + preAfterUserEdit);
      currentProgram.getListing().setComment(siteAddr,
          ghidra.program.model.listing.CommentType.PRE, null);
      if (!new DartValueAnalyzer().analyzeFunction(currentProgram, caller, monitor, log))
        throw new AssertionError(log.toString());
    } finally {
      dc.dispose();
    }
  }
}
