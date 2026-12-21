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
    if (source.equals("L2")) checkStubs();
    println("STARTUP_PASS " + source
        + " functions=" + currentProgram.getFunctionManager().getFunctionCount());
  }

  private void checkStubs() {
    var block = currentProgram.getMemory().getBlock("DartObjects_vm");
    if (block == null) block = currentProgram.getMemory().getBlock("DartObjects_isolate");
    var anchor = block.getStart();
    var facts = currentProgram.getUsrPropertyManager().getStringPropertyMap(DartObjectGraph.FACTS);
    var refs = JsonParser.parseString(facts.getString(anchor)).getAsJsonObject()
        .getAsJsonObject("roots").getAsJsonObject("references");
    int named = 0, indexed = 0, functions = 0, imported = 0;
    for (String role : refs.keySet()) {
      if (role.startsWith("stub[")) indexed++;
      if (!role.startsWith("stub.")) continue;
      named++;
      var code = anchor.add(8L * refs.get(role).getAsLong());
      if (!"Code".equals(JsonParser.parseString(facts.getString(code)).getAsJsonObject()
          .get("kind").getAsString())) throw new AssertionError("invalid Code for " + role);
      String name = "Stub_" + role.substring(5);
      if (DartObjectGraph.from(currentProgram, code).stream().anyMatch(link -> {
        var addr = link.getToAddress();
        var f = currentProgram.getFunctionManager().getFunctionAt(addr);
        if (f == null) return false;
        if (f.getName().equals(name)) return true;
        for (var sym : currentProgram.getSymbolTable().getSymbols(addr)) {
          if (sym.getName().equals(name)) return true;
        }
        return false;
      })) functions++;
      else if (DartObjectGraph.from(currentProgram, code).stream().anyMatch(link -> {
        var f = currentProgram.getFunctionManager().getFunctionAt(link.getToAddress());
        return f != null && f.getSymbol().getSource() == ghidra.program.model.symbol.SourceType.IMPORTED;
      })) imported++;
      else throw new AssertionError("no function for " + role);
    }
    if (named > 0 && (indexed != 0 || functions + imported != named))
      throw new AssertionError("inconsistent stub publication");
    println("STUB_ROOTS named=" + named + " indexed=" + indexed + " functions=" + functions
        + " imported=" + imported);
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
