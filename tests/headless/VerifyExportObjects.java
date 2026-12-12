import ghidart.analysis.DartValueAnalyzer;
import ghidart.importer.B4aImporter;
import ghidart.snapshot.DartObjectGraph;
import ghidart.snapshot.DartSnapshotAnalyzer;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.script.GhidraScript;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.symbol.SourceType;
import java.nio.file.Path;
import java.util.LinkedHashMap;

public class VerifyExportObjects extends GhidraScript {
  private void require(boolean condition, String message) {
    if (!condition)
      throw new AssertionError(message);
  }

  @Override
  public void run() throws Exception {
    var args = getScriptArgs();
    boolean export = !args[0].equals("l2");
    boolean partial = args[0].equals("partial");
    boolean decoded = !args[0].equals("l3") && !partial;
    var log = new MessageLog();
    if (args[0].equals("l23")) {
      require(new DartSnapshotAnalyzer().added(
                  currentProgram, currentProgram.getMemory(), monitor, log),
          log.toString());
    }
    if (export) {
      B4aImporter.importFile(currentProgram, Path.of(args[1]), monitor, log);
      if (!decoded)
        require(currentProgram.getUsrPropertyManager().getStringPropertyMap("ghidart.L2.objects.v1")
                == null,
            "L2 ran during standalone import");
      if (partial) {
        var properties = currentProgram.getUsrPropertyManager();
        var base =
            currentProgram.getAddressFactory().getAddressSpace("OTHER").getAddress(0x100000000L);
        currentProgram.getMemory()
            .createUninitializedBlock("DartObjects_vm", base, 32, false)
            .setArtificial(true);
        properties.createStringPropertyMap("ghidart.L2.objects.v1")
            .add(base, "{\"kind\":\"Code\",\"object\":{\"ownerRef\":0,\"refId\":0}}");
      }
      if (args[0].equals("l32")) {
        require(new DartSnapshotAnalyzer().added(
                    currentProgram, currentProgram.getMemory(), monitor, log),
            log.toString());
      }
      require(currentProgram.getMemory().getBlock("DartSlots_THR") != null, "THR model missing");
    } else {
      require(new DartSnapshotAnalyzer().added(
                  currentProgram, currentProgram.getMemory(), monitor, log),
          log.toString());
    }
    println(log.toString());
    var selected = new AddressSet();
    var entries = new LinkedHashMap<String, ghidra.program.model.listing.Function>();
    for (int i = 2; i < args.length; i++) {
      String[] row = args[i].split("=");
      var address = currentProgram.getImageBase().add(Long.parseUnsignedLong(row[1], 16));
      var fn = currentProgram.getFunctionManager().getFunctionContaining(address);
      require(fn != null, "missing function at " + row[1]);
      entries.put(row[0], fn);
      selected.add(fn.getEntryPoint());
    }
    require(new DartValueAnalyzer().added(currentProgram, selected, monitor, log), log.toString());
    println(log.toString());
    var decomp = new DecompInterface();
    require(decomp.openProgram(currentProgram), decomp.getLastMessage());
    try {
      for (var entry : entries.entrySet()) {
        var fn = entry.getValue();
        var result = decomp.decompileFunction(fn, 30, monitor);
        require(result.decompileCompleted(), result.getErrorMessage());
        String c = result.getDecompiledFunction().getC();
        println("OBJECT_C " + entry.getKey() + " " + fn.getEntryPoint() + "\n" + c);
        var semantics = DartValueAnalyzer.objectUses(currentProgram, fn);
        for (var use : semantics) {
          var identity = currentProgram.getAddressFactory().getAddress(use.declaration());
          var site = currentProgram.getAddressFactory().getAddress(use.site());
          println("OBJECT_FACT " + entry.getKey() + " " + use.kind() + " "
              + DartObjectGraph.describe(currentProgram, identity));
          require(currentProgram.getReferenceManager().getReference(site, identity, -1) == null,
              "Synthetic declaration leaked into XREF");
        }
        switch (entry.getKey()) {
          case "make" ->
            require(fn.getReturnType().getName().contains("Frozen"), "Missing native factory type");
          case "use" ->
            require(c.contains("text")
                    && semantics.stream().anyMatch(use -> use.kind().equals("field-read")),
                "Missing typed field through call");
          case "method" ->
            require(semantics.stream().noneMatch(use -> use.kind().equals("receiver-input")),
                "Closure wrapper used as receiver");
          case "greet" ->
            require(c.contains("Hello Dart") && c.contains("你好 Dart"), "Missing strings");
        }
      }
    } finally {
      decomp.dispose();
    }
    if (!decoded && entries.containsKey("make")) {
      var fn = entries.get("make");
      var pool =
          currentProgram.getUsrPropertyManager().getStringPropertyMap(B4aImporter.POOL_FACTS);
      ghidra.program.model.address.Address removed = null;
      String original = null;
    scan:
      for (var instruction : currentProgram.getListing().getInstructions(fn.getBody(), true)) {
        for (var ref :
            currentProgram.getReferenceManager().getReferencesFrom(instruction.getAddress())) {
          String raw = pool.getString(ref.getToAddress());
          if (raw == null || !raw.contains("instanceCid") || !raw.contains("\"stable\":true"))
            continue;
          original = raw;
          removed = ref.getToAddress();
          pool.add(removed, original.replace("\"stable\":true", "\"stable\":false"));
          break scan;
        }
      }
      require(removed != null, "no stable instance test slot");
      var storage = fn.getReturn().getVariableStorage();
      var one = new AddressSet(fn.getEntryPoint());
      new DartValueAnalyzer().added(currentProgram, one, monitor, new MessageLog());
      require(!fn.getReturnType().getName().contains("Frozen"), "Stale return survived revocation");
      require(storage.equals(fn.getReturn().getVariableStorage()), "Return storage changed");
      pool.add(removed, original);
      new DartValueAnalyzer().added(currentProgram, one, monitor, new MessageLog());
      require(fn.getReturnType().getName().contains("Frozen"), "Restored type failed");
      fn.setReturnType(
          ghidra.program.model.data.UnsignedLongLongDataType.dataType, SourceType.USER_DEFINED);
      new DartValueAnalyzer().added(currentProgram, one, monitor, new MessageLog());
      require(fn.getSignatureSource() == SourceType.USER_DEFINED, "User prototype overwritten");
    }
    if (decoded && export) {
      var make = entries.get("make");
      make.setName("my_factory", SourceType.USER_DEFINED);
      B4aImporter.importFile(currentProgram, Path.of(args[1]), monitor, log);
      require(make.getName().equals("my_factory"), "repeat import replaced user name");
    }
    println("OBJECT_PASS " + args[0]);
  }
}
