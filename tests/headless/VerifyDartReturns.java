import ghidart.analysis.DartValueAnalyzer;
import ghidart.target.DartTarget;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.script.GhidraScript;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.data.DoubleDataType;
import ghidra.program.model.data.Undefined8DataType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.SourceType;
import java.util.HashMap;
import ghidra.program.model.pcode.PcodeOp;
import java.util.Set;

/** Check floating return recovery and redefinition counterexamples on returns.dart. */
public class VerifyDartReturns extends GhidraScript {
  private static final Set<String> DOUBLE_RETURNS =
      Set.of("inner", "outer", "loadBox", "readBox", "clobber", "pick", "overwrite");
  private static final Set<String> WORD_RETURNS = Set.of("boxed", "boxLoad", "word");

  @Override
  protected void run() throws Exception {
    var functions = new HashMap<String, Function>();
    var selected = new AddressSet();
    for (var f : currentProgram.getFunctionManager().getFunctions(true)) {
      if (!f.getName(true).contains("returns.dart::")) continue;
      if (!DOUBLE_RETURNS.contains(f.getName()) && !WORD_RETURNS.contains(f.getName())
          && !"pinned".equals(f.getName())) continue;
      functions.put(f.getName(), f);
      selected.add(f.getEntryPoint());
    }
    var required = new java.util.HashSet<String>(DOUBLE_RETURNS);
    required.addAll(WORD_RETURNS);
    required.add("pinned");
    if (!functions.keySet().equals(required))
      throw new AssertionError("Rebuild the fixture from tests/fixtures/returns.dart: "
          + functions.keySet());

    var pinned = functions.get("pinned");
    pinned.setReturn(Undefined8DataType.dataType,
        DartTarget.resultStorage(currentProgram, DoubleDataType.dataType), SourceType.USER_DEFINED);
    pinned.setSignatureSource(SourceType.USER_DEFINED);
    var floating = DartTarget.resultStorage(currentProgram, DoubleDataType.dataType);
    var word = DartTarget.wordResult(currentProgram);

    for (int pass = 0; pass < 2; pass++) {
      var log = new MessageLog();
      if (!new DartValueAnalyzer().analyzeFunctions(currentProgram, selected, monitor, log))
        throw new AssertionError(log.toString());
      for (String name : DOUBLE_RETURNS) {
        var f = functions.get(name);
        if (!f.getReturnType().isEquivalent(DoubleDataType.dataType)
            || !f.getReturn().getVariableStorage().equals(floating))
          throw new AssertionError("Expected double return at " + name + ": "
              + f.getPrototypeString(false, false) + " store=" + f.getReturn().getVariableStorage());
      }
      for (String name : WORD_RETURNS) {
        var f = functions.get(name);
        if (f.getReturnType().isEquivalent(DoubleDataType.dataType)
            || !f.getReturn().getVariableStorage().equals(word))
          throw new AssertionError("Expected word return at " + name + ": "
              + f.getPrototypeString(false, false) + " store=" + f.getReturn().getVariableStorage());
      }
      if (!pinned.getReturnType().isEquivalent(Undefined8DataType.dataType)
          || pinned.getSignatureSource() != SourceType.USER_DEFINED)
        throw new AssertionError("User signature changed: " + pinned.getPrototypeString(false, false));

      var dc = new DecompInterface();
      try {
        if (!dc.openProgram(currentProgram)) throw new AssertionError(dc.getLastMessage());
        String load = decompile(dc, functions.get("loadBox"));
        String read = decompile(dc, functions.get("readBox"));
        String box = decompile(dc, functions.get("boxLoad"));
        String clobber = decompile(dc, functions.get("clobber"));
        String pick = decompile(dc, functions.get("pick"));
        String overwrite = decompile(dc, functions.get("overwrite"));
        for (var code : new String[] {load, read, box, clobber, pick, overwrite}) {
          if (code.contains("extraout_")) throw new AssertionError("Lost value: " + code);
        }
        boolean hasAllocDouble = box.contains("allocate_double_stub") || box.contains("Stub_AllocateDouble");
        if (!load.contains("return *(double *)") || !read.contains("loadBox(")
            || !box.contains("readBox(") || !hasAllocDouble
            || !box.contains("*(double *)"))
          throw new AssertionError("Floating chain not recovered: " + load + read + box);
        verifyPayload(dc, functions.get("boxLoad"), functions.get("readBox"));
        if (!clobber.contains("outer(") || !clobber.contains("word(")
            || !clobber.contains("+ (double)"))
          throw new AssertionError("Clobber counterexample: " + clobber);
        if (!pick.contains("outer(") || !pick.contains("2.5") || !pick.contains("if ("))
          throw new AssertionError("Branch counterexample: " + pick);
        if (!overwrite.contains("outer(") || !overwrite.contains("2.5")
            || !overwrite.matches("(?s).*return\\s+[^;]*2\\.5.*"))
          throw new AssertionError("Overwrite counterexample: " + overwrite);
      } finally {
        dc.dispose();
      }
    }
    println("RETURNS_PASS " + functions.get("boxLoad").getEntryPoint());
  }

  // The scalar result must reach the box payload on both allocation paths.
  // Merely printing readBox() and some double store does not prove this.
  private void verifyPayload(DecompInterface dc, Function caller, Function source) {
    var result = dc.decompileFunction(caller, 30, monitor);
    if (!result.decompileCompleted()) throw new AssertionError(result.getErrorMessage());
    for (var it = result.getHighFunction().getPcodeOps(); it.hasNext();) {
      var store = it.next();
      if (store.getOpcode() != PcodeOp.STORE || store.getInput(2).getSize() != 8) continue;
      var value = store.getInput(2);
      while (value.getDef() != null && (value.getDef().getOpcode() == PcodeOp.CAST
          || value.getDef().getOpcode() == PcodeOp.COPY)) value = value.getDef().getInput(0);
      var call = value.getDef();
      if (call != null && call.getOpcode() == PcodeOp.CALL
          && source.getEntryPoint().equals(call.getInput(0).getAddress())) return;
    }
    throw new AssertionError("No readBox result stored in boxLoad: " + result.getDecompiledFunction().getC());
  }

  private String decompile(DecompInterface dc, Function f) {
    var result = dc.decompileFunction(f, 30, monitor);
    if (!result.decompileCompleted()) throw new AssertionError(result.getErrorMessage());
    return result.getDecompiledFunction().getC();
  }
}
