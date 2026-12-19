import ghidart.analysis.DartAbiAnalyzer;
import ghidart.analysis.DartFunctionAnalyzer;
import ghidart.analysis.DartPoolReferences;
import ghidart.importer.B4aFacts;
import ghidart.target.DartTarget;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.script.GhidraScript;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.data.DoubleDataType;
import ghidra.program.model.data.Undefined8DataType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.pcode.HighFunctionDBUtil;
import ghidra.program.model.symbol.SourceType;
import java.util.HexFormat;
import java.util.List;

/** Machine-only x64 checks. No installed Dart SDK or exported App is required. */
public class VerifyDartX64 extends GhidraScript {
  private static void require(boolean ok, String reason) {
    if (!ok) throw new AssertionError(reason);
  }

  @Override
  public void run() throws Exception {
    var p = currentProgram;
    require(DartTarget.of(p) == DartTarget.X64 && p.getRegister("PP").equals(p.getRegister("R15"))
        && p.getRegister("THR").equals(p.getRegister("R14"))
        && p.getRegister("ARGS").equals(p.getRegister("R10")), "Dart register roles");
    var word = Undefined8DataType.dataType;
    var fp = DoubleDataType.dataType;
    var model = p.getCompilerSpec().getDefaultCallingConvention();
    var slots = model.getStorageLocations(p, new ghidra.program.model.data.DataType[] {
        fp, word, fp, word, word, word, word, word, word, word}, true, false);
    String[] expected = {"XMM0_Qa", "RDI", "XMM1_Qa", "RSI", "RDX", "RBX", "R8", "R9", "R10"};
    for (int i = 0; i < expected.length; i++) {
      require(slots[i].getFirstVarnode().getAddress().equals(p.getRegister(expected[i]).getAddress()),
          "ABI storage " + i + ": " + slots[i]);
    }
    require(slots[9].isStackStorage() && slots[9].getStackOffset() == 8, "stack return address");
    var block = p.getMemory().createInitializedBlock("managed", toAddr(0x1000), 0x300, (byte) 0, monitor, false);
    block.setExecute(true);

    // Unaligned frame; load [PP+0x17] then return. The slot is at 0x18.
    var literal = discover(0x1003, "554889e5498b47175dc3");
    var range = new DartPoolReferences.Range(literal.getEntryPoint(), literal.getBody().getMaxAddress());
    var pool = ghidart.listing.DartSlotViews.exportedStructure(p, "DartObjectPool", 32, monitor);
    int hits = DartPoolReferences.scan(p, List.of(range), (site, offset, type) -> {
      require(site.equals(toAddr(0x1007)) && offset == 24, "tagged PP offset " + offset);
      p.getReferenceManager().addMemoryReference(site, pool.add(offset), type, SourceType.ANALYSIS, -1);
      return true;
    }, monitor);
    require(hits == 1, "one PP read");
    var facts = p.getUsrPropertyManager().createStringPropertyMap(B4aFacts.POOL_FACTS);
    var slot = pool.add(24);
    facts.add(slot, "{\"stable\":true,\"string\":\"fixture\"}");
    require(decompile(literal).contains("\"fixture\""), "missing stable PP literal");
    facts.add(slot, "{\"stable\":false,\"string\":\"fixture\"}");
    require(!decompile(literal).contains("fixture"), "stale mutable PP literal");

    // CMP RSP,[THR+0x38]; JBE slow; MOV RAX,RDI; POP RBP; RET;
    // slow: CALL [THR+0x240]; JMP resume. Changing only CMP's left
    // operand to RAX must leave an ordinary indirect call.
    guard(0x1101, "66", true);
    guard(0x1201, "46", false);
    println("X64_PASS managed ABI, bounded CFG, PP literals and stack checks");
  }

  private Function discover(long start, String hex) throws Exception {
    Address entry = toAddr(start);
    var bytes = HexFormat.of().parseHex(hex);
    currentProgram.getMemory().setBytes(entry, bytes);
    var range = new AddressSet(entry, entry.add(bytes.length - 1));
    var log = new MessageLog();
    DartFunctionAnalyzer.recover(currentProgram, new AddressSet(), range, true, monitor, log);
    var function = currentProgram.getFunctionManager().getFunctionAt(entry);
    require(function != null && range.equals(function.getBody()) && !function.hasNoReturn(), log.toString());
    return function;
  }

  private void guard(long start, String modrm, boolean expected) throws Exception {
    var f = discover(start, "554889e5493b" + modrm + "3876054889f85dc341ff9640020000ebf2");
    var log = new MessageLog();
    require(new DartAbiAnalyzer().added(currentProgram, new AddressSet(f.getEntryPoint()), monitor, log),
        log.toString());
    boolean found = false;
    for (var symbol : currentProgram.getSymbolTable().getSymbols(toAddr(start + 15))) {
      var override = HighFunctionDBUtil.readOverride(symbol);
      if (override != null) {
        var signature = (ghidra.program.model.listing.FunctionSignature) override.getDataType();
        found |= "__dart_stack_check".equals(signature.getCallingConventionName());
      }
    }
    require(expected == found, "unexpected stack-check contract: " + log);
    if (expected) require(!decompile(f).contains("extraout_"), "guard clobbered a live register");
  }

  private String decompile(Function f) {
    var dc = new DecompInterface();
    try {
      require(dc.openProgram(currentProgram), dc.getLastMessage());
      var result = dc.decompileFunction(f, 20, monitor);
      require(result.decompileCompleted(), result.getErrorMessage());
      return result.getDecompiledFunction().getC();
    } finally {
      dc.dispose();
    }
  }
}
