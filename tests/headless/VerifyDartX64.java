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
    var block = p.getMemory().createInitializedBlock("managed", toAddr(0x1000), 0x1000, (byte) 0, monitor, false);
    block.setExecute(true);

    // Unaligned frame; load [PP+0x17] then return. The slot is at 0x18.
    var literal = discover(0x1003, "554889e5498b47175dc3");
    var range = new DartPoolReferences.Range(literal.getEntryPoint(), literal.getBody().getMaxAddress());
    var pool = ghidart.listing.DartSlotViews.exportedStructure(p, "DartObjectPool", 32, monitor);
    int hits = DartPoolReferences.scan(p, List.of(range), (site, offset, type) -> {
      require(site.equals(toAddr(0x1007)) && offset == 24, "tagged PP offset " + offset);
      ghidart.listing.DartSlotViews.linkSlotReference(p, site, pool.add(offset), type, "PP");
      return true;
    }, monitor);
    require(hits == 1, "one PP read");
    require(p.getReferenceManager().getReference(toAddr(0x1007), pool.add(24), 1) != null,
        "PP read must bind to memory operand 1 for Listing navigation");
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
    ghidart.analysis.DartThreadAnalyzer.publishThreadAccesses(p, region, monitor);
    var thr = p.getAddressFactory().getAddressSpace("THR");
    var refs = p.getReferenceManager();
    require(refs.getReference(toAddr(0x1105), thr.getAddress(0x38), 1).getReferenceType().isRead()
        && refs.getReference(toAddr(0x1110), thr.getAddress(0x240), 0).getReferenceType().isRead(),
        "THR stack limit and slow path must bind to their memory operands");
    require(ghidart.analysis.DartThreadAnalyzer.publishThreadAccesses(p, region, monitor) == 0,
        "duplicate THR references on reanalysis");
    require(ghidart.analysis.DartThreadAnalyzer.provedThreadOffset(p, "stack_limit") == 0x38,
        "structural THR stack_limit role not proved");
    require(ghidart.analysis.DartThreadAnalyzer.provedThreadOffset(p, "stack_overflow_stub") == 0x240,
        "structural THR stack_overflow_stub role not proved");
    require(ghidart.analysis.DartThreadAnalyzer.threadPointerType(p) != null,
        "/Dart/DartThread structure must be published from proved roles");
    require(ghidart.listing.DartNamespaces.findNamespace(p, p.getGlobalNamespace(), "Library") == null,
        "Fresh THR publication must not create legacy Library namespace");
    var runtimeThr = ghidart.listing.DartNamespaces.findNamespace(p,
        ghidart.listing.DartNamespaces.findNamespace(p, p.getGlobalNamespace(), "Runtime"), "THR");
    require(runtimeThr != null && p.getSymbolTable().getSymbols(runtimeThr).hasNext(),
        "THR slots must be published under Runtime::THR");
    // Auto-analysis publishThreadAccesses alone must already type THR as DartThread*.
    var autoGuardC = decompile(p.getFunctionManager().getFunctionAt(toAddr(0x1101)));
    require(autoGuardC.contains("THR->stack_limit") && autoGuardC.contains("THR->stack_overflow_stub")
        && !autoGuardC.contains("extraout_") && !autoGuardC.contains("unaff_"),
        "Auto-analysis DartThread typing did not render proved THR fields: " + autoGuardC);
    // Running DartValueAnalyzer afterwards must stay idempotent and preserve DartThread*.
    var thrLog = new MessageLog();
    require(new DartValueAnalyzer().added(p, new AddressSet(toAddr(0x1101)), monitor, thrLog),
        thrLog.toString());
    var guardC = decompile(p.getFunctionManager().getFunctionAt(toAddr(0x1101)));
    require(guardC.contains("THR->stack_limit") && guardC.contains("THR->stack_overflow_stub")
        && !guardC.contains("extraout_") && !guardC.contains("unaff_"),
        "DartValueAnalyzer did not preserve DartThread typing: " + guardC);
    helperRoles();
    autoStubPrototypes();
    namespaceMigration();
    poolConstantLifting();
    poolClassNavigationAndStaticFields();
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
    p.getMemory().createInitializedBlock("DartObjects_isolate", record, 0x100, (byte) 0,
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
    facts.add(record.add(16),
        "{\"kind\":\"RootReference\",\"name\":\"object_store.range_error_stub_without_fpu_regs_stub\"}");
    require(analyzer.added(p, selection, monitor, log), log.toString());
    var ranged = decompile(caller);
    require("__dart_range_error".equals(overrideName(0x1307))
        && !ranged.contains(barrier.getName() + "("), "range error alias " + ranged);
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

    // x64 StoreBarrier: MOV R11B,[RBX-1]; SHR R11D,2; AND R11D,[THR+0x50];
    // TEST [RAX-1],R11B; JZ done; CALL wrapper. Stale upper bytes of R11 must
    // not survive as extraout_R11 or CONCAT71, and RDX must survive wrapper.
    discover(0x1580, "554889e55dc3");
    var storeBarrier = discover(0x1500,
        "554889e548894317448a5bff41c1eb0245235e50448458ff7405e8610000004889d05dc3");
    var badBarrier = discover(0x1540,
        "554889e5448a5bff41c1eb0345235e50448458ff7405e8250000004889d05dc3");
    ghidart.analysis.DartThreadAnalyzer.publishThreadAccesses(p, storeBarrier.getBody(), monitor);
    require(ghidart.analysis.DartThreadAnalyzer.provedThreadOffset(p, "write_barrier_mask") == 0x50,
        "structural THR write_barrier_mask role not proved");
    var barrierSet = new AddressSet(storeBarrier.getBody());
    barrierSet.add(badBarrier.getBody());
    require(analyzer.added(p, barrierSet, monitor, log), log.toString());
    require("__dart_barrier_RBX".equals(overrideName(0x151a)), "StoreBarrier wrapper override");
    require(overrideName(0x1556) == null, "wrong shift count accepted as StoreBarrier");
    var barrierC = decompile(storeBarrier);
    require(!barrierC.contains("extraout_R11") && !barrierC.contains("CONCAT")
        && !barrierC.contains("extraout_RDX"), "dirty StoreBarrier C: " + barrierC);

    // x64 InitSuspendableFunctionStub + SuspendStub (kResumePcDistance == 5).
    discover(0x1600, "554889e54d8b57175041ff96400200004889ec5d488945f0c3");
    var suspendBytes = HexFormat.of().parseHex("488b5df0488d4df04829e1554889e5488b550048895af090904889ec5dc3");
    p.getMemory().setBytes(toAddr(0x1640), suspendBytes);
    var suspendRange = new AddressSet(toAddr(0x1640), toAddr(0x1640 + suspendBytes.length - 1));
    var disStub = new ghidra.app.cmd.disassemble.DisassembleCommand(toAddr(0x1640), suspendRange, true);
    disStub.enableCodeAnalysis(false);
    disStub.applyTo(p, monitor);
    p.getFunctionManager().createFunction("Stub_Await", toAddr(0x1640), suspendRange, SourceType.ANALYSIS);
    var asyncBytes = HexFormat.of().parseHex(
        "554889e54883ec18e873ffffffe8aeffffff4889ec5dc348c7c0371300004889ec5dc3");
    p.getMemory().setBytes(toAddr(0x1680), asyncBytes);
    var asyncRange = new AddressSet(toAddr(0x1680), toAddr(0x1680 + asyncBytes.length - 1));
    var dis = new ghidra.app.cmd.disassemble.DisassembleCommand(toAddr(0x1680), asyncRange, true);
    dis.enableCodeAnalysis(false);
    dis.applyTo(p, monitor);
    Address resumeSeed = ghidart.analysis.DartX64Helpers.suspendResumeSeed(p, toAddr(0x168d), asyncRange);
    require(toAddr(0x1697).equals(resumeSeed), "x64 resume PC seed: " + resumeSeed);
    var disResume = new ghidra.app.cmd.disassemble.DisassembleCommand(resumeSeed, asyncRange, true);
    disResume.enableCodeAnalysis(false);
    disResume.applyTo(p, monitor);
    // Simulate DartAotAnalyzer setting the resume fallthrough before ABI runs.
    p.getListing().getInstructionAt(toAddr(0x168d)).setFallThrough(resumeSeed);
    var asyncCaller = p.getFunctionManager().createFunction("async_caller", toAddr(0x1680), asyncRange, SourceType.ANALYSIS);
    require(asyncCaller != null && asyncCaller.getBody().contains(toAddr(0x1697)), "async body missing resume");
    require(analyzer.added(p, new AddressSet(asyncCaller.getEntryPoint()), monitor, log), log.toString());
    require("__dart_call_init".equals(overrideName(0x1688)), "InitAsync override");
    require("__dart_call_suspend_value".equals(overrideName(0x168d)), "SuspendStub override");
    var asyncC = decompile(asyncCaller);
    require(asyncC.contains("1337"), "post-await body truncated: " + asyncC);

    // Stable non-patchable PP Code indirect call: MOV R11,[PP+0x17]; CALL [R11+7].
    // Positive: slot 0x18 maps to a stable Code target -> CALL_OVERRIDE_UNCONDITIONAL
    // resolves directly to pool_code_callee. Negative: patchable slot 0x20 stays indirect.
    var codeCallee = discover(0x1700, "554889e54889f85dc3");
    codeCallee.setName("pool_code_callee", SourceType.ANALYSIS);
    var stableCaller = discover(0x1720, "554889e54d8b5f1741ff53075dc3");
    var patchableCaller = discover(0x1740, "554889e54d8b5f1f41ff53075dc3");
    DartPoolReferences.scan(p,
        List.of(
            new DartPoolReferences.Range(stableCaller.getEntryPoint(), stableCaller.getBody().getMaxAddress()),
            new DartPoolReferences.Range(patchableCaller.getEntryPoint(), patchableCaller.getBody().getMaxAddress())),
        (site, offset, type) -> true,
        java.util.Map.of(24L, codeCallee.getEntryPoint()),
        monitor);
    var stableRefs = p.getReferenceManager().getReferencesFrom(toAddr(0x1728));
    boolean hasOverride = false;
    for (var r : stableRefs) {
      hasOverride |= r.getReferenceType() == RefType.CALL_OVERRIDE_UNCONDITIONAL
          && r.getToAddress().equals(codeCallee.getEntryPoint());
    }
    require(hasOverride, "Missing CALL_OVERRIDE_UNCONDITIONAL for stable PP Code call");
    for (var r : p.getReferenceManager().getReferencesFrom(toAddr(0x1748))) {
      require(r.getReferenceType() != RefType.CALL_OVERRIDE_UNCONDITIONAL,
          "Patchable PP Code slot must not receive CALL_OVERRIDE_UNCONDITIONAL");
    }
    var stableC = decompile(stableCaller);
    require(stableC.contains("pool_code_callee(") && !stableC.contains("code **"),
        "Stable PP Code call did not decompile directly: " + stableC);
    var patchableC = decompile(patchableCaller);
    require(patchableC.contains("code **") && !patchableC.contains("pool_code_callee"),
        "Patchable PP Code call must remain indirect: " + patchableC);

    // x64 INT3 has COMPUTED_CALL_TERMINATOR flow in Ghidra SLEIGH.
    // A stub ending in CALL [THR+0x208]; INT3 must be proved no-return,
    // while a stub that pops RBP and returns must stay returning.
    var noRetBytes = HexFormat.of().parseHex("554889e541ff9608020000cc");
    p.getMemory().setBytes(toAddr(0x1780), noRetBytes);
    var noRetRange = new AddressSet(toAddr(0x1780), toAddr(0x1780 + noRetBytes.length - 1));
    var disNoRet = new ghidra.app.cmd.disassemble.DisassembleCommand(toAddr(0x1780), noRetRange, true);
    disNoRet.enableCodeAnalysis(false);
    disNoRet.applyTo(p, monitor);
    var noRetStub = p.getFunctionManager().createFunction("x64_int3_noreturn", toAddr(0x1780), noRetRange, SourceType.ANALYSIS);
    var retStub = discover(0x17a0, "554889e541ff96080200005dc3");
    int noRetCount = DartFunctionAnalyzer.recoverNoReturns(p,
        new AddressSet(noRetStub.getEntryPoint()).union(new AddressSet(retStub.getEntryPoint())), monitor);
    require(noRetCount == 1 && noRetStub.hasNoReturn(), "x64 CALL [THR]; INT3 stub not proved no-return");
    require(!retStub.hasNoReturn(), "x64 returning stub falsely marked no-return");

    // WriteBarrierWrappersStub: consecutive 13-byte per-register wrappers + INT3 padding.
    String wbGood = "524889c241ff96f80100005ac3" // RAX
        + "524889ca41ff96f80100005ac3"           // RCX
        + "524889d241ff96f80100005ac3"           // RDX
        + "cccccc";                              // INT3 padding
    var wbGoodBytes = HexFormat.of().parseHex(wbGood);
    p.getMemory().setBytes(toAddr(0x17c0), wbGoodBytes);
    var wrappers = ghidart.analysis.DartStubContracts.writeBarrierWrappers(
        p, toAddr(0x17c0), toAddr(0x17c0 + wbGoodBytes.length - 1));
    require(wrappers.size() == 3
        && "RAX".equals(wrappers.get(0).register()) && wrappers.get(0).threadOffset() == 0x1f8
        && "RCX".equals(wrappers.get(1).register()) && wrappers.get(1).entry().equals(toAddr(0x17cd))
        && "RDX".equals(wrappers.get(2).register()) && wrappers.get(2).entry().equals(toAddr(0x17da)),
        "x64 WriteBarrierWrappers decode failed: " + wrappers);
    // Negative: mismatched THR offset on second wrapper must reject the entire split.
    String wbBad = "524889c241ff96f80100005ac3" + "524889ca41ff96000200005ac3";
    var wbBadBytes = HexFormat.of().parseHex(wbBad);
    p.getMemory().setBytes(toAddr(0x17f0), wbBadBytes);
    require(ghidart.analysis.DartStubContracts.writeBarrierWrappers(
        p, toAddr(0x17f0), toAddr(0x17f0 + wbBadBytes.length - 1)).isEmpty(),
        "mismatched WriteBarrierWrappers THR offset must be rejected");
  }

  private void autoStubPrototypes() throws Exception {
    var p = currentProgram;
    // Live RDX across BOTH (*THR->stack_overflow_stub)() and AllocateMintWithoutFPURegs,
    // without ever invoking DartAbiAnalyzer: Auto-Analysis DartThread + stub prototypes
    // alone must eliminate extraout_RDX and bogus Mint parameters.
    var autoMint = discover(0x1880, "554889e55dc3");
    autoMint.setName("allocate_mint_without_fpu_regs_stub", SourceType.ANALYSIS);
    // PUSH RBP; MOV RBP,RSP; MOV RDX,RDI; CMP RSP,[THR+0x38]; JBE slow;
    // resume: CALL autoMint; MOV [RAX+7],RDX; POP RBP; RET;
    // slow: CALL [THR+0x240]; JMP resume
    // 0x18a0: 55 48 89 e5 48 89 fa 49 3b 66 38 76 0b
    // 0x18ad: e8 ce ff ff ff 48 89 50 07 5d c3
    // 0x18b8: 41 ff 96 40 02 00 00 eb ec
    var caller = discover(0x18a0,
        "554889e54889fa493b6638760be8ceffffff488950075dc341ff9640020000ebec");
    ghidart.analysis.DartThreadAnalyzer.publishThreadAccesses(p, caller.getBody(), monitor);
    int published = ghidart.analysis.DartStubContracts.publishStubPrototypes(
        p, "isolate",
        java.util.Map.of("object_store.allocate_mint_without_fpu_regs_stub", autoMint.getEntryPoint()),
        java.util.Set.of(), monitor);
    require(published >= 1 && "__dart_mint".equals(autoMint.getCallingConventionName())
        && autoMint.getParameterCount() == 0,
        "Auto-Analysis must publish __dart_mint prototype on AllocateMint stub");
    String autoC = decompile(caller);
    require(!autoC.contains("extraout_") && autoC.contains("THR->stack_overflow_stub")
        && autoC.contains("allocate_mint_without_fpu_regs_stub()"),
        "Auto-Analysis must eliminate extraout_ across stack_overflow_stub and AllocateMint: " + autoC);
  }

  private void namespaceMigration() throws Exception {
    var p = currentProgram;
    var symTab = p.getSymbolTable();
    var global = p.getGlobalNamespace();
    p.getOptions("ghidart").setInt("namespacePresentation", 1);
    var oldLib = ghidart.listing.DartNamespaces.namespace(p, global, "Library", false, SourceType.ANALYSIS);
    var oldThr = ghidart.listing.DartNamespaces.namespace(p, oldLib, "THR", false, SourceType.ANALYSIS);
    var oldPp = ghidart.listing.DartNamespaces.namespace(p, oldLib, "PP", false, SourceType.ANALYSIS);
    var oldScope = ghidart.listing.DartNamespaces.namespace(p, oldPp, "isolate", false, SourceType.ANALYSIS);
    var oldPool = ghidart.listing.DartNamespaces.namespace(p, oldScope, "pool_42", false, SourceType.ANALYSIS);
    symTab.createLabel(toAddr(0x1800), "migrated_thr_slot", oldThr, SourceType.ANALYSIS);
    symTab.createLabel(toAddr(0x1808), "migrated_pp_slot", oldPool, SourceType.ANALYSIS);
    var emptyUnresolved = ghidart.listing.DartNamespaces.namespace(p, global, "Unresolved", false, SourceType.ANALYSIS);
    ghidart.listing.DartNamespaces.namespace(p, emptyUnresolved, "isolate", false, SourceType.ANALYSIS);

    ghidart.listing.DartNamespaces.migrate(p, monitor);

    require(p.getOptions("ghidart").getInt("namespacePresentation", 0) == 2,
        "namespacePresentation must advance to v2");
    require(symTab.getNamespace("Library", global) == null,
        "Empty Library namespace must be pruned after v2 migration");
    require(symTab.getNamespace("Unresolved", global) == null,
        "Empty Unresolved namespace must be pruned after v2 migration");
    var runtime = symTab.getNamespace("Runtime", global);
    var newThr = ghidart.listing.DartNamespaces.findNamespace(p, runtime, "THR");
    var newPool = ghidart.listing.DartNamespaces.findNamespace(p,
        ghidart.listing.DartNamespaces.findNamespace(p,
            ghidart.listing.DartNamespaces.findNamespace(p, runtime, "PP"), "isolate"), "pool_42");
    require(newThr != null && symTab.getSymbol("migrated_thr_slot", toAddr(0x1800), newThr) != null,
        "THR slot must migrate to Runtime::THR");
    require(newPool != null && symTab.getSymbol("migrated_pp_slot", toAddr(0x1808), newPool) != null,
        "PP slot must migrate to Runtime::PP::isolate::pool_42");

    // USER_DEFINED symbols in legacy Library::THR must remain untouched.
    p.getOptions("ghidart").setInt("namespacePresentation", 1);
    var userLib = ghidart.listing.DartNamespaces.namespace(p, global, "Library", false, SourceType.ANALYSIS);
    var userThr = ghidart.listing.DartNamespaces.namespace(p, userLib, "THR", false, SourceType.ANALYSIS);
    var userSym = symTab.createLabel(toAddr(0x1810), "user_thr_slot", userThr, SourceType.USER_DEFINED);
    ghidart.listing.DartNamespaces.migrate(p, monitor);
    require(userSym.getParentNamespace().equals(userThr)
        && symTab.getNamespace("Library", global) != null,
        "v2 migration must preserve USER_DEFINED symbols inside legacy Library::THR");
    userSym.delete();
    ghidart.listing.DartNamespaces.prune(p, userLib, monitor);
    require(symTab.getNamespace("Library", global) == null,
        "Manual prune after removing user symbol must clean up Library");
  }

  private void poolConstantLifting() throws Exception {
    var p = currentProgram;
    var anchor = p.getAddressFactory().getAddressSpace("OTHER").getAddress(0x200000000L);
    var facts = p.getUsrPropertyManager().getStringPropertyMap(DartObjectGraph.FACTS);
    p.getOptions("ghidart.L2").setString("ghidart.L2.isolate.cids", "{\"instance\":45}");

    // Target records inside DartObjects_isolate (indices 8..15 -> offsets 0x40..0x78)
    Address constObjRec = anchor.add(8 * 8L);
    Address ownerClsRec = anchor.add(9 * 8L);
    Address fieldRec = anchor.add(10 * 8L);
    Address nullRec = anchor.add(11 * 8L);
    facts.add(constObjRec, "{\"serialized\":{\"refId\":8,\"cid\":45,\"references\":[],\"scalars\":[]}}");
    DartObjectGraph.name(p, ownerClsRec, "Class Packages::demo::demo.dart::MyClass");
    facts.add(fieldRec, "{\"kind\":\"Field\",\"object\":{\"refId\":10,\"ownerRefId\":9},"
        + "\"storage\":{\"isStatic\":true,\"offsetOrId\":7}}");
    DartObjectGraph.name(p, fieldRec, "Field _token@123456");
    DartObjectGraph.name(p, nullRec, "BaseObjects::null");

    // Pool slot records (indices 12..15 -> offsets 0x60..0x78)
    Address immSlot = anchor.add(12 * 8L);
    Address constObjSlot = anchor.add(13 * 8L);
    Address fieldSlot = anchor.add(14 * 8L);
    Address patchableSlot = anchor.add(15 * 8L);
    long piBits = Double.doubleToRawLongBits(3.141592653589793);
    facts.add(immSlot, "{\"poolRef\":1,\"index\":0,\"bits\":16,\"kind\":\"IMMEDIATE\","
        + "\"refId\":0,\"imm\":" + piBits + ",\"stableTaggedBits\":17}");
    facts.add(constObjSlot, "{\"poolRef\":1,\"index\":1,\"bits\":17,\"kind\":\"TAGGED\","
        + "\"refId\":8,\"imm\":0,\"stableTaggedBits\":17}");
    facts.add(fieldSlot, "{\"poolRef\":1,\"index\":2,\"bits\":17,\"kind\":\"TAGGED\","
        + "\"refId\":10,\"imm\":0,\"stableTaggedBits\":17}");
    facts.add(patchableSlot, "{\"poolRef\":1,\"index\":3,\"bits\":1,\"kind\":\"TAGGED\","
        + "\"refId\":11,\"imm\":0,\"stableTaggedBits\":17}");
    DartObjectGraph.link(p, constObjSlot, constObjRec, RefType.DATA);
    DartObjectGraph.link(p, fieldSlot, fieldRec, RefType.DATA);
    DartObjectGraph.link(p, patchableSlot, nullRec, RefType.DATA);

    // 1. MOVSD XMM0, [PP + 0xf]; MOVSD [RDI], XMM0 -> folds double constant 3.14159...
    var dblFn = discover(0x1900, "554889e5f2410f10470ff20f11075dc3");
    DartObjectGraph.link(p, toAddr(0x1904), immSlot, RefType.READ);
    String dblC = decompile(dblFn);
    require(dblC.contains("3.14159") && !dblC.contains("PP + 0xf"),
        "MOVSD PP immediate did not fold as double constant: " + dblC);

    // 2. CMP RDI, [PP + 0x17] (const_Object); MOV RAX, [PP + 0x1f] (Field);
    //    MOV RAX, [PP + 0x27] (patchable null -> MUST stay live memory load).
    var cmpFn = discover(0x1940, "554889e5493b7f177406498b471f5dc3498b47275dc3");
    DartObjectGraph.link(p, toAddr(0x1944), constObjSlot, RefType.READ);
    DartObjectGraph.link(p, toAddr(0x194a), fieldSlot, RefType.READ);
    DartObjectGraph.link(p, toAddr(0x1950), patchableSlot, RefType.READ);
    String cmpC = decompile(cmpFn);
    require(cmpC.contains("const_Object"), "CMP PP const Object did not lift: " + cmpC);
    require(cmpC.contains("MyClass") && cmpC.contains("_token"),
        "MOV PP Field did not lift: " + cmpC);
    require(cmpC.contains("PP + 0x27"),
        "Patchable PP slot must NOT be lifted via CPOOLREF: " + cmpC);
  }

  private void poolClassNavigationAndStaticFields() throws Exception {
    var p = currentProgram;
    var anchor = p.getAddressFactory().getAddressSpace("OTHER").getAddress(0x200000000L);
    var facts = p.getUsrPropertyManager().getStringPropertyMap(DartObjectGraph.FACTS);

    // 1. operandDataReference migrates legacy opIndex=-1 to opIndex=0 on PP slot.
    var pp = p.getAddressFactory().getAddressSpace("PP");
    Address ppSlot = pp.getAddress(0x18);
    Address codeTarget = toAddr(0x1900);
    ghidart.listing.DartSlotViews.dataReference(p, ppSlot, codeTarget);
    require(p.getReferenceManager().getReference(ppSlot, codeTarget, -1) != null, "legacy -1 ref");
    ghidart.listing.DartSlotViews.operandDataReference(p, ppSlot, codeTarget);
    require(p.getReferenceManager().getReference(ppSlot, codeTarget, 0) != null
        && p.getReferenceManager().getReference(ppSlot, codeTarget, -1) == null,
        "operandDataReference must migrate PP->target ref from -1 to opIndex 0");

    // 2. ClassRef resolution and const Instance field decoding via /Dart/L2 layout.
    var dtm = p.getDataTypeManager();
    var l2Path = new ghidra.program.model.data.CategoryPath("/Dart/L2/isolate");
    var enumStruct = new ghidra.program.model.data.StructureDataType(l2Path, "CID_900_DemoLocale", 0x20, dtm);
    enumStruct.replaceAtOffset(0, ghidra.program.model.data.QWordDataType.dataType, 8, "tags", null);
    enumStruct.replaceAtOffset(8, ghidra.program.model.data.QWordDataType.dataType, 8, "index_8", null);
    enumStruct.replaceAtOffset(0x10, ghidra.program.model.data.QWordDataType.dataType, 8, "_name@1234_10", null);
    dtm.addDataType(enumStruct, ghidra.program.model.data.DataTypeConflictHandler.REPLACE_HANDLER);

    Address enumClsRec = anchor.add(16 * 8L);
    Address enumStrRec = anchor.add(17 * 8L);
    Address enumInstRec = anchor.add(18 * 8L);
    Address enumSlotRec = anchor.add(19 * 8L);
    facts.add(enumClsRec, "{\"kind\":\"Class\",\"layout\":{\"typePath\":\"/Dart/L2/isolate/CID_900_DemoLocale\"}}");
    DartObjectGraph.name(p, enumClsRec, "Class Packages::demo::locale.dart::DemoLocale");
    facts.add(enumStrRec, "{\"inheritedString\":{\"value\":\"zhCn\"}}");
    facts.add(enumInstRec, "{\"immutable\":true,\"instanceSlots\":["
        + "{\"byteOffset\":8,\"targetRef\":0,\"unboxed\":56},"
        + "{\"byteOffset\":16,\"targetRef\":17}]}");
    DartObjectGraph.link(p, enumInstRec, enumClsRec, RefType.DATA);
    facts.add(enumSlotRec, "{\"poolRef\":1,\"index\":4,\"bits\":17,\"kind\":\"TAGGED\","
        + "\"refId\":18,\"imm\":0,\"stableTaggedBits\":17}");
    DartObjectGraph.link(p, enumSlotRec, enumInstRec, RefType.DATA);

    var enumInfo = ghidart.snapshot.DartPoolValues.describeSlotRecord(p, enumSlotRec);
    require(enumInfo != null && "const DemoLocale.zhCn".equals(enumInfo.summary()),
        "Expected enum summary const DemoLocale.zhCn, got: " + (enumInfo == null ? "null" : enumInfo.summary()));
    require(enumInfo.primaryClass() != null
        && "Packages::demo::locale.dart::DemoLocale".equals(enumInfo.primaryClass().qualifiedName())
        && "/Dart/L2/isolate/CID_900_DemoLocale".equals(enumInfo.primaryClass().typePath()),
        "Expected ClassRef with qualifiedName & typePath: " + enumInfo.primaryClass());
    var decoded = ghidart.snapshot.DartPoolValues.decodedInstanceFields(p, enumSlotRec);
    require(decoded.size() == 2
        && "index".equals(decoded.get(0).fieldName()) && decoded.get(0).valueSummary().startsWith("56 ")
        && "_name".equals(decoded.get(1).fieldName()) && "\"zhCn\"".equals(decoded.get(1).valueSummary()),
        "Unexpected decoded const fields: " + decoded);

    // 3. Structural THR write_barrier_wrapper_RDI, array_write_barrier_entry,
    //    and DartStaticFieldTable struct typing (THR->field_table_values->MyClass__token).
    var wbRdiFn = discover(0x1a00,
        "554889e5448a5fff41c1eb0245235e50448458ff740741ff96a00500004889f85dc3");
    var arrWbFn = discover(0x1a40,
        "554889e549894500448a5aff41c1eb0245235e50448458ff740741ff96000200004889d05dc3");
    var staticLoadFn = discover(0x1a80, "554889e5498b4670488b40385dc3");

    var thr = p.getAddressFactory().getAddressSpace("THR");
    var thrOwner = ghidart.listing.DartSlotViews.exportedOwner(p, "DartThread");
    ghidart.listing.DartSlotViews.slot(p, thr.getAddress(0x70), thrOwner,
        "field_table_values", "Synthetic field_table_values for static table test", SourceType.ANALYSIS);
    ghidart.analysis.DartThreadAnalyzer.recordProvedThreadRole(p, "field_table_values", 0x70);
    var barrierRegion = new AddressSet(toAddr(0x1a00), toAddr(0x1a90));
    ghidart.analysis.DartThreadAnalyzer.publishThreadAccesses(p, barrierRegion, monitor);

    require(ghidart.analysis.DartThreadAnalyzer.provedThreadOffset(p, "write_barrier_mask") == 0x50,
        "write_barrier_mask not proved");
    require(ghidart.analysis.DartThreadAnalyzer.provedThreadOffset(p, "write_barrier_wrapper_RDI") == 0x5a0,
        "write_barrier_wrapper_RDI not proved");
    require(ghidart.analysis.DartThreadAnalyzer.provedThreadOffset(p, "array_write_barrier_entry") == 0x200,
        "array_write_barrier_entry not proved");

    String wbRdiC = decompile(wbRdiFn);
    require(wbRdiC.contains("THR->write_barrier_wrapper_RDI") && !wbRdiC.contains("extraout_"),
        "Expected typed THR->write_barrier_wrapper_RDI without extraout: " + wbRdiC);
    String arrWbC = decompile(arrWbFn);
    require(arrWbC.contains("THR->array_write_barrier_entry") && !arrWbC.contains("extraout_"),
        "Expected typed THR->array_write_barrier_entry without extraout: " + arrWbC);
    String staticC = decompile(staticLoadFn);
    require(staticC.contains("THR->field_table_values->MyClass__token"),
        "Expected typed DartStaticFieldTable field MyClass__token: " + staticC);

    // 4. Empty String ("", length=0), TypedData, Record, and LibraryPrefix PP slots.
    Address emptyStrRec = anchor.add(20 * 8L);
    Address emptyStrSlot = anchor.add(21 * 8L);
    Address typedDataRec = anchor.add(22 * 8L);
    Address typedDataSlot = anchor.add(23 * 8L);
    Address recordRec = anchor.add(24 * 8L);
    Address recordSlot = anchor.add(25 * 8L);
    Address prefixNameRec = anchor.add(26 * 8L);
    Address prefixRec = anchor.add(27 * 8L);
    Address prefixSlot = anchor.add(28 * 8L);

    facts.add(emptyStrRec, "{\"kind\":\"String\",\"encoding\":\"latin1\",\"length\":0,\"payload\":\"00001000\","
        + "\"serialized\":{\"refId\":20,\"cid\":93,\"references\":[],\"scalars\":[0],\"dataOffset\":0,\"dataLength\":0}}");
    facts.add(emptyStrSlot, "{\"poolRef\":1,\"index\":5,\"bits\":17,\"kind\":\"TAGGED\","
        + "\"refId\":20,\"imm\":0,\"stableTaggedBits\":17}");
    DartObjectGraph.link(p, emptyStrSlot, emptyStrRec, RefType.DATA);

    facts.add(typedDataRec, "{\"serialized\":{\"refId\":22,\"cid\":132,\"references\":[],"
        + "\"scalars\":[16,4,-1],\"dataOffset\":64,\"dataLength\":64}}");
    DartObjectGraph.link(p, typedDataRec, toAddr(0x1040), RefType.DATA);
    facts.add(typedDataSlot, "{\"poolRef\":1,\"index\":6,\"bits\":17,\"kind\":\"TAGGED\","
        + "\"refId\":22,\"imm\":0,\"stableTaggedBits\":17}");
    DartObjectGraph.link(p, typedDataSlot, typedDataRec, RefType.DATA);

    facts.add(recordRec, "{\"serialized\":{\"refId\":24,\"cid\":67,\"references\":[17,11],"
        + "\"scalars\":[2],\"dataOffset\":-1,\"dataLength\":0}}");
    facts.add(recordSlot, "{\"poolRef\":1,\"index\":7,\"bits\":17,\"kind\":\"TAGGED\","
        + "\"refId\":24,\"imm\":0,\"stableTaggedBits\":17}");
    DartObjectGraph.link(p, recordSlot, recordRec, RefType.DATA);

    facts.add(prefixNameRec, "{\"inheritedString\":{\"value\":\"deferred_pkg\"}}");
    facts.add(prefixRec, "{\"declaration\":{\"cid\":46,\"refId\":27,\"nameRefId\":26,\"ownerRefId\":-1,\"signatureRefId\":-1},"
        + "\"serialized\":{\"refId\":27,\"cid\":46,\"references\":[26,11],\"scalars\":[1,1],\"dataOffset\":-1,\"dataLength\":0}}");
    facts.add(prefixSlot, "{\"poolRef\":1,\"index\":8,\"bits\":17,\"kind\":\"TAGGED\","
        + "\"refId\":27,\"imm\":0,\"stableTaggedBits\":17}");
    DartObjectGraph.link(p, prefixSlot, prefixRec, RefType.DATA);

    var emptyInfo = ghidart.snapshot.DartPoolValues.describeSlotRecord(p, emptyStrSlot);
    require(emptyInfo != null && emptyInfo.kind() == ghidart.snapshot.DartPoolValues.Kind.STRING
        && "String \"\"".equals(emptyInfo.summary()) && "".equals(emptyInfo.stringLiteral()),
        "Expected empty String \"\", got: " + emptyInfo);
    var tdInfo = ghidart.snapshot.DartPoolValues.describeSlotRecord(p, typedDataSlot);
    require(tdInfo != null && tdInfo.kind() == ghidart.snapshot.DartPoolValues.Kind.TYPED_DATA
        && "TypedData[16 x 4B]".equals(tdInfo.summary()) && toAddr(0x1040).equals(tdInfo.fileTarget()),
        "Expected TypedData[16 x 4B] with fileTarget, got: " + tdInfo);
    var recInfo = ghidart.snapshot.DartPoolValues.describeSlotRecord(p, recordSlot);
    require(recInfo != null && recInfo.kind() == ghidart.snapshot.DartPoolValues.Kind.RECORD
        && recInfo.summary().contains("\"zhCn\"") && recInfo.summary().contains("null"),
        "Expected Record(\"zhCn\", null), got: " + recInfo);
    var preInfo = ghidart.snapshot.DartPoolValues.describeSlotRecord(p, prefixSlot);
    require(preInfo != null && preInfo.kind() == ghidart.snapshot.DartPoolValues.Kind.LIBRARY_PREFIX
        && preInfo.summary().contains("deferred_pkg"),
        "Expected LibraryPrefix deferred_pkg, got: " + preInfo);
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
