import ghidart.analysis.DartValueAnalyzer;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.script.GhidraScript;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.listing.Function;
import java.util.HashSet;

/** Check both the stored evidence and native output on fixtures/dispatch.dart. */
public class VerifyDartDispatch extends GhidraScript {
  @Override
  protected void run() throws Exception {
    var callees = new HashSet<Function>();
    Function root = null;
    for (var f : currentProgram.getFunctionManager().getFunctions(true)) {
      if (!f.getName(true).contains("dispatch.dart::")) continue;
      if (f.getName().equals("localNested")) root = f;
      if (f.getName().equals("fetch")) callees.add(f);
    }
    if (root == null || callees.size() != 2) throw new AssertionError("Missing fixture methods");
    for (int pass = 0; pass < 2; pass++) verify(root, callees);
    println("DISPATCH_PASS " + root.getEntryPoint());
  }

  private void verify(Function caller, java.util.Set<Function> methods) throws Exception {
    var log = new MessageLog();
    if (!new DartValueAnalyzer().analyzeFunction(currentProgram, caller, monitor, log))
      throw new AssertionError(log.toString());
    var facts = DartValueAnalyzer.savedValues(currentProgram, caller);
    var targets = facts.uses().stream().filter(u -> u.kind().equals("call-target") && u.origin() == null).toList();
    if (targets.size() != 2 || !caller.getCalledFunctions(monitor).containsAll(methods))
      throw new AssertionError("Expected both fetch implementations: " + targets);
    String site = targets.get(0).site();
    // TEST SIL consumes one byte. ARM64 tests a W register.
    int flagWidth = currentProgram.getLanguage().getProcessor().toString().equals("x86") ? 1 : 4;
    if (!site.equals(targets.get(1).site()) || facts.calls().stream().noneMatch(
        c -> c.site().equals(site) && c.input() == 1 && c.width() == flagWidth))
      throw new AssertionError("Missing forwarded flag at " + site);
    var dc = new DecompInterface();
    try {
      if (!dc.openProgram(currentProgram)) throw new AssertionError(dc.getLastMessage());
      var result = dc.decompileFunction(caller, 20, monitor);
      if (!result.decompileCompleted()) throw new AssertionError(result.getErrorMessage());
      var code = result.getDecompiledFunction().getC();
      println(code);
      if (caller.getParameterCount() != 2 || code.contains("extraout_") || !code.contains("->text")
          || !code.replaceAll("\\s+", "").contains("," + caller.getParameter(1).getName() + ");"))
        throw new AssertionError("Missing argument or returned field: " + code);
    } finally {
      dc.dispose();
    }
  }
}
