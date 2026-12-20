import ghidart.analysis.DartAbiAnalyzer;
import ghidart.analysis.DartFunctionAnalyzer;
import ghidart.analysis.DartValueAnalyzer;
import ghidart.analysis.DartPoolReferences;
import ghidart.importer.B4aFacts;
import ghidart.target.DartTarget;
import ghidart.snapshot.DartObjectGraph;
import ghidra.program.model.symbol.RefType;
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

/** Synthetic x64 checks. No installed Dart SDK or exported App is required. */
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
    var block = p.getMemory().createInitializedBlock("managed", toAddr(0x1000), 0x500, (byte) 0, monitor, false);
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
    var region = new AddressSet(toAddr(0x1101), toAddr(0x1218));
    ghidart.listing.DartSlotViews.publishThreadAccesses(p, region, monitor);
    var thr = p.getAddressFactory().getAddressSpace("THR");
    var refs = p.getReferenceManager();
    require(refs.getReference(toAddr(0x1105), thr.getAddress(0x38), -1).getReferenceType().isRead()
        && refs.getReference(toAddr(0x1110), thr.getAddress(0x240), -1).getReferenceType().isRead(),
        "THR stack limit and slow path must point back to their instructions");
    require(ghidart.listing.DartSlotViews.publishThreadAccesses(p, region, monitor) == 0,
        "duplicate THR references on reanalysis");
    helperRoles();
    println("X64_PASS managed ABI, bounded CFG, PP literals, stack checks and SDK helper roles");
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
    boolean found = "__dart_stack_check".equals(overrideName(start + 15));
    require(expected == found, "unexpected stack-check contract: " + log);
    if (expected) {
      String code = decompile(f);
      require(code.contains("THR") && !code.contains("extraout_"), code);
    }
  }

  private void helperRoles() throws Exception {
    var p = currentProgram;
    var record = p.getAddressFactory().getAddressSpace("OTHER").getAddress(0x200000000L);
    p.getMemory().createInitializedBlock("DartObjects_isolate", record, 0x40, (byte) 0,
        monitor, false).setArtificial(true);
    var facts = p.getUsrPropertyManager().createStringPropertyMap(DartObjectGraph.FACTS);
    // Two otherwise identical anonymous callees. Only their Code roots tell
    // us what they preserve. RDX must survive Mint to supply the payload.
    var mint = discover(0x1400, "554889e55dc3");
    var barrier = discover(0x1420, "554889e55dc3");
    var caller = discover(0x1300, "554889e54889fae8f400000048895007e80b0100004889d05dc3");
    facts.add(record, "{\"kind\":\"Code\"}");
    facts.add(record.add(8), "{\"kind\":\"Code\"}");
    facts.add(record.add(16), "{\"kind\":\"RootReference\",\"name\":\"stub.AllocateMintSharedWithoutFPURegs\"}");
    facts.add(record.add(24), "{\"kind\":\"RootReference\",\"name\":\"object_store.array_write_barrier_stub\"}");
    DartObjectGraph.link(p, record.add(16), record, RefType.DATA);
    DartObjectGraph.link(p, record.add(24), record.add(8), RefType.DATA);
    DartObjectGraph.link(p, record, mint.getEntryPoint(), RefType.DATA);
    DartObjectGraph.link(p, record.add(8), barrier.getEntryPoint(), RefType.DATA);
    var log = new MessageLog();
    var selection = new AddressSet(caller.getEntryPoint());
    var analyzer = new DartAbiAnalyzer();
    // A Decompiler window may already be open when the user starts analysis.
    var dc = new DecompInterface();
    try {
      require(dc.openProgram(p), dc.getLastMessage());
      require(analyzer.added(p, selection, monitor, log), log.toString());
      require("__dart_mint".equals(overrideName(0x1307)), "Mint contract " + log);
      require("__dart_array_barrier".equals(overrideName(0x1310)), "barrier contract " + log);
      dc.flushCache();
      var result = dc.decompileFunction(caller, 20, monitor);
      require(result.decompileCompleted(), result.getErrorMessage());
      var code = result.getDecompiledFunction().getC();
      require(!code.contains("extraout_RDX"), code);
    } finally {
      dc.dispose();
    }
    // A null cast cannot reach the adjacent code, even if the machine
    // CALL falls through. Withdrawing the root must restore that path.
    facts.add(record.add(16),
        "{\"kind\":\"RootReference\",\"name\":\"object_store.null_cast_error_stub_without_fpu_regs_stub\"}");
    require(analyzer.added(p, selection, monitor, log), log.toString());
    var stopped = decompile(caller);
    require("__dart_guard".equals(overrideName(0x1307))
        && !stopped.contains(barrier.getName() + "("), "false fallthrough " + stopped);
    facts.add(record.add(16),
        "{\"kind\":\"RootReference\",\"name\":\"object_store.late_initialization_error_stub_without_fpu_regs_stub\"}");
    require(analyzer.added(p, selection, monitor, log), log.toString());
    var field = p.getCompilerSpec().getCallingConvention("__dart_late_error").getStorageLocations(
        p, new ghidra.program.model.data.DataType[] {ghidra.program.model.data.VoidDataType.dataType,
            Undefined8DataType.dataType}, true, false)[1];
    require(field.getFirstVarnode().getAddress().equals(p.getRegister("RSI").getAddress()),
        "LateInitializationErrorABI field " + field);
    var late = decompile(caller);
    require("__dart_late_error".equals(overrideName(0x1307))
        && !late.contains(barrier.getName() + "(") && !late.contains("extraout_"), late);
    facts.remove(record.add(16));
    require(analyzer.added(p, selection, monitor, log), log.toString());
    require(overrideName(0x1307) == null && "__dart_array_barrier".equals(overrideName(0x1310)),
        "reanalysis must withdraw only the unsupported contract");
    require(decompile(caller).contains(barrier.getName() + "("), "stale non-returning call");

    // A direct TypeTestingStub checks RAX, then the caller reads the same
    // object's field. Ordinary Function-owned Code must not acquire this ABI.
    var checked = discover(0x1380, "554889e54889f8e874000000488b40075dc3");
    var check = new AddressSet(checked.getEntryPoint());
    facts.add(record, "{\"kind\":\"Code\",\"object\":{\"refId\":100,\"ownerRef\":105}}");
    facts.add(record.add(40), "{\"kind\":\"Type\",\"type\":{}}");
    require(analyzer.added(p, check, monitor, log), log.toString());
    var tested = decompile(checked);
    require("__dart_type_test".equals(overrideName(0x1387)) && checked.getParameterCount() == 1
        && tested.contains(mint.getName() + "(" + checked.getParameter(0).getName() + ")")
        && !tested.contains("extraout_"), tested);
    facts.add(record.add(40), "{\"kind\":\"Function\"}");
    require(analyzer.added(p, check, monitor, log), log.toString());
    require(overrideName(0x1387) == null, "Function-owned Code retained a type check");

    // Identical root, but the second callee overwrites EDX before the push.
    // Only the first has evidence for the current InitStaticFieldABI.
    var init = discover(0x1440, "554889e552585dc3");
    var other = discover(0x1460, "554889e531d252585dc3");
    var load = discover(0x13a0, "554889e54889fae894000000488b40075dc3");
    var invalid = discover(0x13c0, "554889e54889fae894000000488b40075dc3");
    facts.add(record.add(48), "{\"kind\":\"Code\"}");
    facts.add(record.add(56), "{\"kind\":\"RootReference\",\"name\":\"stub.InitStaticField\"}");
    DartObjectGraph.link(p, record.add(56), record.add(48), RefType.DATA);
    DartObjectGraph.link(p, record.add(48), init.getEntryPoint(), RefType.DATA);
    DartObjectGraph.link(p, record.add(48), other.getEntryPoint(), RefType.DATA);
    var loads = new AddressSet(load.getBody());
    loads.add(invalid.getBody());
    require(analyzer.added(p, loads, monitor, log), log.toString());
    var loaded = decompile(load);
    require("__dart_static_init".equals(overrideName(0x13a7)) && load.getParameterCount() == 1
        && loaded.contains(init.getName() + "(" + load.getParameter(0).getName() + ")")
        && !loaded.contains("extraout_"), loaded);
    require(overrideName(0x13c7) == null, "clobbered field register accepted");

    // MOV ECX,3; MOV RAX,[THR+0x60]; CALL [RAX+RCX*8]. The slot
    // happens to exist in the Dart dispatch table, but 3 is not a proved CID.
    facts.add(record.add(32), "{\"kind\":\"DispatchCodeIndex\",\"index\":19,\"target\":\""
        + mint.getEntryPoint() + "\"}");
    var indexed = discover(0x1350, "554889e5b903000000498b4660ff14c85dc3");
    require(new DartValueAnalyzer().analyzeFunction(p, indexed, monitor, log), log.toString());
    var uses = DartValueAnalyzer.savedValues(p, indexed).uses();
    require(uses.stream().noneMatch(u -> u.kind().equals("call-target") && u.origin() == null)
        && !indexed.getCalledFunctions(monitor).contains(mint), "false dispatch: " + uses);
  }

  private String overrideName(long site) {
    for (var symbol : currentProgram.getSymbolTable().getSymbols(toAddr(site))) {
      var override = HighFunctionDBUtil.readOverride(symbol);
      if (override != null) {
        return ((ghidra.program.model.listing.FunctionSignature) override.getDataType())
            .getCallingConventionName();
      }
    }
    return null;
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
