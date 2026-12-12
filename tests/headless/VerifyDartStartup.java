import ghidart.analysis.DartStartupAnalyzer;
import ghidart.importer.B4aImporter;
import ghidra.app.script.GhidraScript;
import ghidra.program.util.GhidraProgramUtilities;

public class VerifyDartStartup extends GhidraScript {
  @Override
  protected void run() {
    String[] args = getScriptArgs();
    String source = DartStartupAnalyzer.status(currentProgram);
    if (!args[0].equals(source))
      throw new AssertionError("expected " + args[0] + ", got " + source);
    if (source.contains("L3") != B4aImporter.isImported(currentProgram))
      throw new AssertionError("unexpected b4a import state");
    if (source.contains("L2") && currentProgram.getMemory().getBlock("DartObjects_isolate") == null)
      throw new AssertionError("missing isolate scope");
    if (!source.isEmpty() && !GhidraProgramUtilities.isAnalyzed(currentProgram))
      throw new AssertionError("successful analysis was not persisted");
    if (source.contains("L2")
        && !"PUBLISHED".equals(
            currentProgram.getOptions("ghidart.L2").getString("L2.status", "")))
      throw new AssertionError("snapshot only partially published");
    println("STARTUP_PASS " + source
        + " functions=" + currentProgram.getFunctionManager().getFunctionCount());
  }
}
