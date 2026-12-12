import com.google.gson.JsonParser;
import ghidart.snapshot.DartObjectGraph;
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
    if (source.contains("L2") && currentProgram.getMemory().getBlock("DartObjects_vm") == null)
      checkMergedRoots();
    println("STARTUP_PASS " + source
        + " functions=" + currentProgram.getFunctionManager().getFunctionCount());
  }

  private void checkMergedRoots() {
    var anchor = currentProgram.getMemory().getBlock("DartObjects_isolate").getStart();
    var facts = currentProgram.getUsrPropertyManager().getStringPropertyMap(DartObjectGraph.FACTS);
    var roots = JsonParser.parseString(facts.getString(anchor)).getAsJsonObject()
        .getAsJsonObject("roots");
    var refs = roots.getAsJsonObject("references");
    for (String role : new String[] {"true", "false", "null"}) {
      if (!refs.get(role + "_obj").equals(refs.get(role + "_api_handle")))
        throw new AssertionError("misaligned API handle for " + role);
    }
    long pool = refs.get("object_store.global_object_pool").getAsLong();
    var object = JsonParser.parseString(facts.getString(anchor.add(pool * 8))).getAsJsonObject();
    if (!"ObjectPool".equals(object.get("kind").getAsString()) || !object.has("firstSlot"))
      throw new AssertionError("global pool has no published slots");
    println("MERGED_ROOTS pool=" + pool + " dispatch=" + roots.getAsJsonArray("dispatchCodeIndices").size()
        + " indexedStubs=" + refs.keySet().stream().filter(k -> k.startsWith("stub[")).count());
  }
}
