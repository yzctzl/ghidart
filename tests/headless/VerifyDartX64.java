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
    require(slots[0].size() == 8, "managed double return must be scalar");
    // The default must stay scalar. Only callers using both words
    // justify the second return register of MakePairInstr.
    var wide = ghidra.program.model.data.Undefined.getUndefinedDataType(16);
    require(!DartTarget.resultStorage(p, wide).isCompoundStorage(), "default inferred RDX");
    var pair = p.getCompilerSpec().getCallingConvention("__dart_pair").getStorageLocations(
        p, new ghidra.program.model.data.DataType[] {wide}, true, false)[0];
    require(pair.isCompoundStorage() && pair.getVarnodes()[0].getAddress().equals(p.getRegister("RDX").getAddress())
        && pair.getVarnodes()[1].getAddress().equals(p.getRegister("RAX").getAddress()), "Record result " + pair);
    require(slots[9].isStackStorage() && slots[9].getStackOffset() == 8, "stack return address");
    var block = p.getMemory().createInitializedBlock("managed", toAddr(0x1000), 0x2000, (byte) 0, monitor, false);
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
    var limitRef = refs.getReference(toAddr(0x1105), thr.getAddress(0x38), -1);
    var slowRef = refs.getReference(toAddr(0x1110), thr.getAddress(0x240), -1);
    require(limitRef != null && limitRef.getReferenceType().isRead()
        && slowRef != null && slowRef.getReferenceType().isRead(),
        "THR stack limit and slow path must bind at mnemonic (opIndex=-1)");
    require(refs.getReference(toAddr(0x1105), thr.getAddress(0x38), 1) == null
        && refs.getReference(toAddr(0x1110), thr.getAddress(0x240), 0) == null,
        "THR references must NOT bind to memory operands (would clash with DartThread* THR local)");
    require(ghidart.analysis.DartThreadAnalyzer.publishThreadAccesses(p, region, monitor) == 0,
        "duplicate THR references on reanalysis");
    require(ghidart.analysis.DartThreadAnalyzer.provedThreadOffset(p, "stack_limit") == 0x38,
        "structural THR stack_limit role not proved");
    require(ghidart.analysis.DartThreadAnalyzer.provedThreadOffset(p, "stack_overflow_stub") == 0x240,
        "structural THR stack_overflow_stub role not proved");
    require(ghidart.analysis.DartThreadAnalyzer.threadPointerType(p) != null,
        "/Dart/DartThread structure must be published from proved roles");
    var thrStruct = (ghidra.program.model.data.Structure) p.getDataTypeManager().getDataType(
        new ghidra.program.model.data.CategoryPath("/Dart"), "DartThread");
    var stackLimitComp = thrStruct.getComponentAt(0x38);
    require(stackLimitComp != null && "stack_limit".equals(stackLimitComp.getFieldName())
        && stackLimitComp.getLength() == 8,
        "DartThread.stack_limit must be an 8-byte pointer on 64-bit, got: " + stackLimitComp);
    // Verify GUI-equivalent Listing markup (doRegVariableMarkup + includeInferredVariableMarkup)
    // renders THR->stack_limit / THR->stack_overflow_stub cleanly with NO THR->field0_0x0 artifact.
    var guiFormat = new ghidra.program.model.listing.CodeUnitFormat(
        new ghidra.program.model.listing.CodeUnitFormatOptions(
            ghidra.program.model.listing.CodeUnitFormatOptions.ShowBlockName.NEVER,
            ghidra.program.model.listing.CodeUnitFormatOptions.ShowNamespace.NON_LOCAL,
            null, true, true, true, true, false, true, false,
            new ghidra.app.util.template.TemplateSimplifier()));
    String limitListing = guiFormat.getRepresentationString(p.getListing().getInstructionAt(toAddr(0x1105)));
    String slowListing = guiFormat.getRepresentationString(p.getListing().getInstructionAt(toAddr(0x1110)));
    require(limitListing.contains("THR->stack_limit") && !limitListing.contains("field0_0x0"),
        "Unexpected THR stack_limit Listing markup: " + limitListing);
    require(slowListing.contains("THR->stack_overflow_stub") && !slowListing.contains("field0_0x0"),
        "Unexpected THR stack_overflow_stub Listing markup: " + slowListing);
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
    leafCalls();
    boolRoles();
    verifyFramelessLoopAndRc7();
    verifyTryCatchRecovery();
    verifyRc8Regressions();
    namespaceMigration();
    verifyStackDispatch();
    verifyUnresolvedRegisterDispatch();
    verifyPair();
    verifyTails();
    println("X64_PASS managed ABI, bounded CFG, PP literals, stack checks and SDK helper roles");
  }

  private void verifyTails() throws Exception {
    var p = currentProgram;
    var target = synthetic(0x1b00, "tail_word", "488d4707c3"); // lea rax,[rdi+7]; ret
    var word = Undefined8DataType.dataType;
    target.addParameter(new ghidra.program.model.listing.ParameterImpl("value", word, p),
        SourceType.USER_DEFINED);
    target.setReturnType(word, SourceType.USER_DEFINED);
    var direct = synthetic(0x1b40, "direct_tail", "4889f7ebbb"); // mov rdi,rsi; jmp tail_word
    var indirect = synthetic(0x1b80, "unknown_tail", "ffe0"); // jmp rax
    var log = new MessageLog();
    var entries = new AddressSet(direct.getEntryPoint());
    entries.add(indirect.getEntryPoint());
    require(new DartAbiAnalyzer().added(p, entries, monitor, log), log.toString());
    var code = decompile(direct);
    require(!direct.hasNoReturn() && !indirect.hasNoReturn()
        && !direct.getBody().contains(target.getEntryPoint())
        && (code.contains("tail_word(param_1)") || code.contains("return param_1 + 7;")) && !code.contains("return;")
        && direct.getReturn().getVariableStorage().equals(DartTarget.wordResult(p)),
        "Lost x64 tail arguments or result: " + code);
  }

  private void verifyPair() throws Exception {
    var p = currentProgram;
    // MOV RAX,RDI; MOV RDX,RSI; RET. Two callers each consume one word.
    var single = synthetic(0x1a00, "pair_single", "4889f84889f2c3");
    synthetic(0x1a40, "pair_low", "554889e5e8b7ffffff4889c14889c84889ec5dc3");
    synthetic(0x1a60, "pair_high", "554889e5e897ffffff4889d14889c84889ec5dc3");
    var refs = p.getReferenceManager();
    refs.addMemoryReference(toAddr(0x1a44), single.getEntryPoint(),
        RefType.UNCONDITIONAL_CALL, SourceType.ANALYSIS, 0);
    var highRef = refs.addMemoryReference(toAddr(0x1a64), single.getEntryPoint(),
        RefType.UNCONDITIONAL_CALL, SourceType.ANALYSIS, 0);
    var abi = new DartAbiAnalyzer();
    var log = new MessageLog();
    var selected = new AddressSet(single.getEntryPoint());
    require(abi.added(p, selected, monitor, log), log.toString());
    require("__dart_pair".equals(single.getCallingConventionName())
        && single.getParameterCount() == 2
        && single.getReturn().getVariableStorage().isCompoundStorage(),
        "single-field x64 callers did not prove a pair: "
            + single.getPrototypeString(false, true));
    refs.delete(highRef);
    require(abi.added(p, selected, monitor, log), log.toString());
    require(!"__dart_pair".equals(single.getCallingConventionName())
        && !single.getReturn().getVariableStorage().isCompoundStorage(),
        "stale x64 pair after high caller removed: " + single.getPrototypeString(false, true));
  }

  private Function synthetic(long start, String name, String hex) throws Exception {
    Address entry = toAddr(start);
    var bytes = HexFormat.of().parseHex(hex);
    currentProgram.getMemory().setBytes(entry, bytes);
    var range = new AddressSet(entry, entry.add(bytes.length - 1));
    var dis = new ghidra.app.cmd.disassemble.DisassembleCommand(entry, range, true);
    dis.enableCodeAnalysis(false);
    dis.applyTo(currentProgram, monitor);
    var function = currentProgram.getFunctionManager().createFunction(
        name, entry, range, SourceType.ANALYSIS);
    require(function != null, "cannot create " + name);
    return function;
  }

  private void verifyStackDispatch() throws Exception {
    var p = currentProgram;
    p.getOptions("ghidart.L2").setInt("isolate.cidBits", 20);
    ghidart.analysis.DartThreadAnalyzer.recordProvedThreadRole(p, "dispatch_table", 0x60);
    for (int i = 0; i < 3; i++) {
      // SHR ECX,12 extracts the CID from [RDI-1]. Only the first variant
      // also passes RDI as the receiver at [RSP+8]. Both test the bool bit.
      long entry = 0x1e00 + i * 0x80;
      var caller = discover(entry, i == 2
          ? "554889e54883ec10488914248b4fff48897c2408c1e90c498b4660ff54c820a810740190c9c3"
          : "554889e54883ec108b4fffc1e90c48"
          + (i == 0 ? "897c2408" : "89742408") + "48891424498b4660ff54c820a810740190c9c3");
      var log = new MessageLog();
      require(new DartAbiAnalyzer().added(p, new AddressSet(caller.getEntryPoint()), monitor, log),
          log.toString());
      require("__dart_stack_args".equals(overrideName(entry + 27)) == (i != 1),
          "dispatch receiver must match the class ID source: " + log);
    }
    // 1-word stack GDT (get:length) and 2-word immediate-store stack GDT (no bool test).
    var oneWord = discover(0x2000, "554889e54883ec108b4fffc1e90c48893c24498b4660ff54c820c9c3");
    var twoImm = discover(0x2080, "554889e54883ec108b4fffc1e90c48897c240848c7042420000000498b4660ff14c8c9c3");
    var extra = new AddressSet(oneWord.getEntryPoint());
    extra.add(twoImm.getEntryPoint());
    var log = new MessageLog();
    require(new DartAbiAnalyzer().added(p, extra, monitor, log), log.toString());
    require("__dart_stack_args".equals(overrideName(0x2016)), "expected 1-word x64 stack GDT: " + log);
    require("__dart_stack_args".equals(overrideName(0x209f)), "expected 2-word imm x64 stack GDT: " + log);
    // x64 Smi-guarded stack GDT where MOV ECX,0x3c sits between TEST DL,1 and JZ.
    var smiGuard = discover(0x2100,
        "554889e54883ec10f6c201b93c00000074068b4affc1e90c488954240848c7042400000000498b4660ff14c8c9c3");
    // x64 callerReadsWord positive (MOV RBX, RAX) vs zeroing-idiom counterexample (XOR EAX, EAX).
    var indUsed = discover(0x2180, "554889e5ffd0c9c3");
    discover(0x21a0, "554889e5e8d7ffffff4889c3c9c3");
    var indZero = discover(0x21c0, "554889e5ffd0c9c3");
    discover(0x21e0, "554889e5e8d7ffffff31c0c9c3");
    var more = new AddressSet(smiGuard.getEntryPoint());
    more.add(indUsed.getEntryPoint());
    more.add(indZero.getEntryPoint());
    require(new DartAbiAnalyzer().added(p, more, monitor, log), log.toString());
    require("__dart_stack_args".equals(overrideName(0x2129)),
        "expected x64 Smi-guarded stack GDT: " + log);
    require(indUsed.getReturn().getVariableStorage().equals(DartTarget.wordResult(p)),
        "x64 caller-consumed indirect tail lost word: " + indUsed.getReturn().getVariableStorage());
    require(indZero.getReturn().getVariableStorage().isVoidStorage()
        || indZero.getReturn().getVariableStorage().isUnassignedStorage(),
        "x64 XOR EAX,EAX zeroing idiom must not prove a word return: "
            + indZero.getReturn().getVariableStorage());
  }

  private void verifyUnresolvedRegisterDispatch() throws Exception {
    var p = currentProgram;
    p.getOptions("ghidart.L2").setInt("isolate.cidBits", 20);
    ghidart.analysis.DartThreadAnalyzer.recordProvedThreadRole(p, "dispatch_table", 0x60);
    // 1. [RDI-1] + RSI prepared + dead post-gap RBX (RDX absent) -> 2 args (receiver, arg1).
    var twoGap = discover(0x2200,
        "554889e548c7c32a00000048c7c6070000008b4fffc1e90c498b4660ff54c8205dc3");
    // 2. Counterexample: RDI overwritten before CALL -> must NOT install override.
    var clobbered = discover(0x2240,
        "554889e58b4fffc1e90c48c7c701000000498b4660ff54c8205dc3");
    var selected = new AddressSet(twoGap.getEntryPoint());
    selected.add(clobbered.getEntryPoint());
    var log = new MessageLog();
    require(new DartValueAnalyzer().analyzeFunctions(p, selected, monitor, log), log.toString());
    var sig = overrideSignature(0x221c);
    require(sig != null && "__dart".equals(sig.getCallingConventionName())
        && sig.getArguments().length == 2,
        "expected 2-arg x64 unresolved register GDT override, got: " + sig);
    require(overrideSignature(0x2255) == null,
        "clobbered x64 receiver must not receive unresolved GDT override: "
            + overrideSignature(0x2255));
    String code = decompile(twoGap);
    require(code.contains("(param_1,7)") || code.contains("(param_1, 7)"),
        "x64 unresolved register GDT call did not render (param_1, 7): " + code);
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
    p.getMemory().createInitializedBlock("DartObjects_isolate", record, 0x800, (byte) 0,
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
    for (var root : List.of("stub.Throw", "object_store.re_throw_stub")) {
      facts.add(record.add(16), "{\"kind\":\"RootReference\",\"name\":\"" + root + "\"}");
      require(analyzer.added(p, selection, monitor, log), log.toString());
      var signature = overrideSignature(0x1307);
      require(signature != null && "__dart_throw".equals(signature.getCallingConventionName())
          && signature.hasNoReturn() && signature.getArguments().length == (root.equals("stub.Throw") ? 1 : 2),
          "Incorrect exception inputs for " + root);
    }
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

  private void leafCalls() throws Exception {
    var p = currentProgram;
    // Generic addrTied function calling CallLeafRuntime (double -> double) with THR->vm_tag:
    // 0x2400: 55 48 89 e5             PUSH RBP; MOV RBP, RSP
    // 0x2404: 49 8b 42 17             MOV RAX, [R10 + 0x17]
    // 0x2408: 48 8b 5c 45 10          MOV RBX, [RBP + RAX*2 + 0x10]
    // 0x240d: f2 48 0f 2a c7          CVTSI2SD XMM0, RDI
    // 0x2412: 55 48 89 e5 48 83 e4 f0 PUSH RBP; MOV RBP, RSP; AND RSP, -0x10
    // 0x241a: 49 8b 86 30 07 00 00    MOV RAX, [R14 + 0x730]
    // 0x2421: 49 89 86 b8 06 00 00    MOV [R14 + 0x6b8], RAX
    // 0x2428: ff d0                   CALL RAX
    // 0x242a: 49 c7 86 b8 06 00 00 08 00 00 00 MOV qword ptr [R14 + 0x6b8], 8
    // 0x2435: 48 89 ec 5d             MOV RSP, RBP; POP RBP
    // 0x2439: f2 48 0f 2c c0          CVTTSD2SI RAX, XMM0
    // 0x243e: 48 01 d8 c9 c3          ADD RAX, RBX; LEAVE; RET
    var leafDouble = discover(0x2400,
        "554889e5498b4217488b5c4510f2480f2ac7554889e54883e4f0"
        + "498b8630070000498986b8060000ffd049c786b806000008000000"
        + "4889ec5df2480f2cc04801d8c9c3");
    // Negative counterexample: dynamic alloca + AND RSP, -0x10 outside a C-leaf bracket.
    // 0x2480: 55 48 89 e5 48 29 cc 48 83 e4 f0 48 89 e0 c9 c3
    var dynamicAlign = discover(0x2480, "554889e54829cc4883e4f04889e0c9c3");

    require(ghidart.analysis.DartLeafCalls.isProvedEnter(p, toAddr(0x2413))
        && ghidart.analysis.DartLeafCalls.isProvedAlign(p, toAddr(0x2416))
        && ghidart.analysis.DartLeafCalls.isProvedLeave(p, toAddr(0x2438)),
        "x64 CallLeafRuntime EnterCFrame/Align/LeaveCFrame must be proved");
    require(!ghidart.analysis.DartLeafCalls.isProvedAlign(p, toAddr(0x2487)),
        "x64 dynamic SUB RSP,RCX; AND RSP,-0x10 must NOT be proved as C-leaf alignment");

    var set = new AddressSet();
    set.add(leafDouble.getBody());
    set.add(dynamicAlign.getBody());
    ghidart.analysis.DartThreadAnalyzer.publishThreadAccesses(p, set, monitor);
    require(Long.valueOf(0x6b8L).equals(ghidart.analysis.DartThreadAnalyzer.provedThreadOffset(p, "vm_tag")),
        "x64 C-leaf call must prove THR->vm_tag offset");

    var log = new MessageLog();
    var abi = new DartAbiAnalyzer();
    var entries = new AddressSet(leafDouble.getEntryPoint());
    for (int pass = 0; pass < 2; pass++) {
      require(abi.added(p, entries, monitor, log), log.toString());
      var sig = overrideSignature(0x2428);
      require(sig != null && "__dart_leaf_c".equals(sig.getCallingConventionName())
          && sig.getArguments().length == 1
          && sig.getArguments()[0].getDataType() instanceof DoubleDataType
          && sig.getReturnType() instanceof DoubleDataType,
          "x64 double leaf contract mismatch: " + sig);
    }

    String dblC = decompile(leafDouble);
    require(dblC.contains("param_1") && dblC.contains("param_2")
        && !dblC.contains("unaff_RBP") && !dblC.contains("auStack"),
        "x64 addrTied leaf caller lost parameters or leaked CFrame corruption:\n" + dblC);
    String alignC = decompile(dynamicAlign);
    require(alignC.contains("0xfffffffffffffff0") || alignC.contains("-0x10"),
        "x64 standalone alignment lost bitwise mask:\n" + alignC);

    // Preserve USER_DEFINED override across reanalysis.
    var manual = new ghidra.program.model.data.FunctionDefinitionDataType(
        "manual_leaf", p.getDataTypeManager());
    manual.setReturnType(ghidra.program.model.data.IntegerDataType.dataType);
    HighFunctionDBUtil.writeOverride(leafDouble, toAddr(0x2428), manual);
    require(abi.added(p, entries, monitor, log), log.toString());
    var preserved = overrideSignature(0x2428);
    require(preserved != null && preserved.getArguments().length == 0
        && preserved.getReturnType().getLength() == 4,
        "x64 manual leaf override replaced during reanalysis");
  }

  private void boolRoles() throws Exception {
    var p = currentProgram;
    // Positive: SubtypeTestCache 3-way dispatch proves bool_true (0x90) and bool_false (0x98).
    var stc = discover(0x2500,
        "554889e54d3b8680000000740841f6c010740feb0431c05dc3"
        + "498b8698000000eb07498b86900000005dc3");
    // Negative: bare TEST AL,0x10 diamond without preceding CMP [THR+null]; JZ must NOT
    // claim bool_true/bool_false (if it did, 0xb0/0xb8 would conflict with 0x90/0x98).
    var bare = discover(0x2540,
        "554889e5a810740beb00498b86b8000000eb07498b86b00000005dc3");

    var set = new AddressSet();
    set.add(stc.getBody());
    set.add(bare.getBody());
    ghidart.analysis.DartThreadAnalyzer.publishThreadAccesses(p, set, monitor);
    require(ghidart.analysis.DartThreadAnalyzer.provedThreadOffset(p, "bool_true") == 0x90L
        && ghidart.analysis.DartThreadAnalyzer.provedThreadOffset(p, "bool_false") == 0x98L,
        "x64 SubtypeTestCache must prove bool_true=0x90 and bool_false=0x98 without conflict");

    String stcC = decompile(stc);
    require(stcC.contains("THR->bool_true") && stcC.contains("THR->bool_false"),
        "x64 decompilation must display THR->bool_true and THR->bool_false:\n" + stcC);
  }

  private void verifyFramelessLoopAndRc7() throws Exception {
    var p = currentProgram;
    // Positive: frameless x64 loop with PUSH RBP; MOV RBP,RSP; CALL [THR+0x240]; MOV RSP,RBP; POP RBP; JMP check
    // and cyclic self-modifying return register (XOR EAX,EAX; ... ADD RAX,1; JMP loop; RET).
    var frameless = synthetic(0x2600, "frameless_loop_x64",
        "31c0493b6638760c4839f87d064883c001ebc3"
            .replace("ebc3", "ebef") // JMP 0x2602 (-17 = 0xef)
        + "c3554889e541ff96400200004889ec5debe3");
    var caller = synthetic(0x2640, "calls_frameless_x64",
        "554889e5e8b7ffffff4883c0015dc3");
    // Negative 1: CMP RSP,[THR+0x38]; JBE done without stack-overflow slow path.
    var nonGuard = synthetic(0x2680, "non_guard_cmp_x64",
        "493b66387605b801000000c3");
    // Negative 2: RAX only defined on one branch must remain void.
    var partial = synthetic(0x26a0, "partial_def_x64",
        "4885ff7405b801000000c3");
    var partialCaller = synthetic(0x26c0, "calls_partial_x64",
        "554889e5e8d7ffffff4883c0015dc3");

    require(ghidart.analysis.DartX64Helpers.isProvedStackLimitCompare(p, toAddr(0x2602)),
        "x64 frameless loop stack-limit compare must be proved");
    require(!ghidart.analysis.DartX64Helpers.isProvedStackLimitCompare(p, toAddr(0x2680)),
        "x64 non-guard CMP RSP,[THR+0x38] must NOT be proved");

    ghidart.analysis.DartThreadAnalyzer.publishThreadAccesses(p, new AddressSet(frameless.getBody()), monitor);

    var log = new MessageLog();
    var entries = new AddressSet();
    for (var f : List.of(frameless, caller, nonGuard, partial, partialCaller)) {
      entries.add(f.getEntryPoint());
    }
    require(new DartAbiAnalyzer().added(p, entries, monitor, log), log.toString());
    require("__dart_stack_check".equals(overrideName(0x2618)),
        "x64 frameless stack-overflow slow call must receive __dart_stack_check: "
            + overrideName(0x2618));
    require(frameless.getReturn().getVariableStorage().equals(DartTarget.wordResult(p)),
        "x64 frameless loop with cyclic ADD RAX,1 must recover RAX return: "
            + frameless.getPrototypeString(false, true));
    require(partial.getReturn().getVariableStorage().isUnassignedStorage(),
        "x64 partial RAX definition must remain void: " + partial.getPrototypeString(false, true));

    String loopC = decompile(frameless);
    require(loopC.contains("dart_current_sp()") && loopC.contains("THR->stack_limit")
        && loopC.contains("(*THR->stack_overflow_stub)()")
        && !loopC.contains("unaff_RBP") && !loopC.contains("uStack0000000000000000")
        && loopC.contains("return "),
        "x64 frameless loop decompilation failed:\n" + loopC);
    String callerC = decompile(caller);
    require(callerC.contains("frameless_loop_x64(param_1)") && callerC.contains("+ 1"),
        "x64 caller of frameless loop lost return value:\n" + callerC);
  }

  private void verifyTryCatchRecovery() throws Exception {
    var p = currentProgram;
    // Callee: LEA RAX,[RDI+5]; RET (48 8d 47 05 c3) at 0x2780.
    var callee = synthetic(0x2780, "x64_try_callee", "488d4705c3");
    // 1. Returning catch block at 0x27a0:
    //    0x27a0: 55 4889e5 4883ec10 (PUSH RBP; MOV RBP,RSP; SUB RSP,0x10)
    //    0x27a8: e8 d3ffffff        (CALL 0x2780)
    //    0x27ad: 4889ec 5d c3       (MOV RSP,RBP; POP RBP; RET)
    //    0x27b2: 488d65f0 4801d0 4889ec 5d c3 (LEA RSP,[RBP-0x10]; ADD RAX,RDX; MOV RSP,RBP; POP RBP; RET)
    var retCatch = synthetic(0x27a0, "x64_try_returning_catch",
        "554889e54883ec10e8d3ffffff4889ec5dc3488d65f04801d04889ec5dc3");
    // 2. Overridden-fallthrough CALL (simulating x64 SuspendStub skipping 5-byte epilogue) at 0x27e0:
    //    0x27e0: 55 4889e5 4883ec10 (8 bytes)
    //    0x27e8: e8 93ffffff        (CALL 0x2780, 5 bytes -> next=0x27ed)
    //    0x27ed: 4889ec 5d c3       (5-byte suspend epilogue: MOV RSP,RBP; POP RBP; RET)
    //    0x27f2: 4883c009 4889ec 5d c3 (resume: ADD RAX,9; MOV RSP,RBP; POP RBP; RET)
    //    0x27fb: 488d65f0 4801d0 4889ec 5d c3 (catch: LEA RSP,[RBP-0x10]; ADD RAX,RDX; epilogue)
    var suspendTry = synthetic(0x27e0, "x64_try_suspend_override",
        "554889e54883ec10e893ffffff4889ec5dc34883c0094889ec5dc3488d65f04801d04889ec5dc3");
    // Disassemble catch + resume blocks and override CALL fallthrough to resume (0x27f2).
    var extraSeeds = new AddressSet();
    extraSeeds.add(toAddr(0x27b2));
    extraSeeds.add(toAddr(0x27f2));
    extraSeeds.add(toAddr(0x27fb));
    var dis = new ghidra.app.cmd.disassemble.DisassembleCommand(
        extraSeeds, new AddressSet(toAddr(0x27a0), toAddr(0x2820)), true);
    dis.enableCodeAnalysis(false);
    dis.applyTo(p, monitor);
    p.getListing().getInstructionAt(toAddr(0x27e8)).setFallThrough(toAddr(0x27f2));

    var edges = new java.util.LinkedHashMap<Address, Address>();
    edges.put(toAddr(0x27a8), toAddr(0x27b2));
    edges.put(toAddr(0x27e8), toAddr(0x27fb));
    ghidart.analysis.DartExceptionEdges.publish(
        p, new AddressSet(toAddr(0x2780), toAddr(0x2820)), edges, monitor);

    var entries = new AddressSet();
    for (var f : new Function[] {callee, retCatch, suspendTry}) entries.add(f.getEntryPoint());
    var log = new MessageLog();
    require(new DartAbiAnalyzer().added(p, entries, monitor, log), log.toString());

    require(retCatch.getParameterCount() == 1,
        "x64 wired catch using RDX must not leak a fake parameter: "
            + retCatch.getPrototypeString(false, true));
    String retC = decompile(retCatch);
    require(retC.contains("dart_exception_thrown()") && retC.contains("dart_caught_exception()")
        && retC.contains("dart_caught_stack_trace()") && !retC.contains("param_2")
        && !retC.contains("Switch with 1 destination"),
        "x64 returning catch decompilation failed:\n" + retC);
    String suspC = decompile(suspendTry);
    require(suspC.contains("dart_exception_thrown()") && suspC.contains("dart_caught_exception()")
        && suspC.contains("+ 9"),
        "x64 overridden-fallthrough try decompilation failed:\n" + suspC);
  }

  private void verifyRc8Regressions() throws Exception {
    var p = currentProgram;
    var root = p.getAddressFactory().getAddressSpace("OTHER").getAddress(0x200000000L);
    var facts = p.getUsrPropertyManager().getStringPropertyMap(DartObjectGraph.FACTS);
    p.getOptions("ghidart.L2").setInt("isolate.cidBits", 20);
    p.getOptions("ghidart.L2").setString("ghidart.L2.isolate.cids",
        "{\"immutableArray\":91,\"array\":90,\"type\":49,\"functionType\":50,\"clazz\":5,\"function\":7}");
    ghidart.analysis.DartThreadAnalyzer.recordProvedThreadRole(p, "dispatch_table", 0x60);

    // Base address 0x2840 for RC-8 x64 fixtures.
    // RC-8a: forwarding wrapper reading ARGS (R10) without reading RDI/RSI directly.
    facts.add(root.add(40 * 8), "{\"baseRole\":\"null\"}");
    facts.add(root.add(41 * 8), "{\"integer\":0}");
    facts.add(root.add(42 * 8), "{\"integer\":2}");
    facts.add(root.add(43 * 8),
        "{\"serialized\":{\"refId\":43,\"cid\":91,\"references\":[40,41,42,41,42,40]}}");
    facts.add(root.add(44 * 8),
        "{\"kind\":\"TAGGED\",\"index\":5,\"bits\":0,\"stableTaggedBits\":0,\"poolRef\":42}");
    DartObjectGraph.link(p, root.add(44 * 8), root.add(43 * 8), RefType.DATA);

    synthetic(0x2840, "x64_rc8_deep", "488d0437c3");
    var fwdWrap = synthetic(0x2860, "x64_rc8_wrap", "554889e5498b421fe8d3ffffff4889ec5dc3");
    var fwdOk = synthetic(0x2880, "x64_rc8_caller_ok",
        "554889e5bf0b000000be160000004d8b5727e8c9ffffff4889ec5dc3");
    var fwdFpNeg = synthetic(0x28b0, "x64_rc8_caller_fp",
        "554889e5bf0b000000be16000000660f57c94d8b5727e895ffffff4889ec5dc3");
    DartObjectGraph.link(p, toAddr(0x288e), root.add(44 * 8), RefType.READ);
    DartObjectGraph.link(p, toAddr(0x28c2), root.add(44 * 8), RefType.READ);

    // RC-8b: Smi-guarded stack-passed ArgumentsDescriptor GDT dispatch at 0x28e0.
    facts.add(root.add(45 * 8),
        "{\"kind\":\"BaseObject\",\"baseRole\":\"cached_vm_object_1\",\"cachedDescriptor\":{\"types\":0,\"count\":1}}");
    facts.add(root.add(46 * 8),
        "{\"kind\":\"TAGGED\",\"index\":6,\"bits\":0,\"stableTaggedBits\":0,\"poolRef\":42}");
    DartObjectGraph.link(p, root.add(46 * 8), root.add(45 * 8), RefType.DATA);
    var smiStack = synthetic(0x28e0, "x64_rc8_smi_stack",
        "554889e54883ec1040f6c701b93c00000074068b4fffc1e90c48893c244d8b572f498b4660ff94c8800000004889ec5dc3");
    DartObjectGraph.link(p, toAddr(0x28fd), root.add(46 * 8), RefType.READ);

    // RC-8c: FieldInitializer, closure-tail caller, GDT ancestor word/double/void overrides.
    var fieldInit = synthetic(0x2920, "x64_rc8_field_init", "554889e5ffd04889ec5dc3");
    var extCallee = synthetic(0x2940, "x64_rc8_ext_callee", "554889e5ffd04889ec5dc3");
    var extClosure = synthetic(0x2960, "x64_rc8_ext_closure", "554889e5e8d7ffffff4889ec5dc3");
    synthetic(0x2980, "x64_rc8_super_word", "b82a000000c3");
    var subWord = synthetic(0x2990, "x64_rc8_sub_word", "554889e5ffd04889ec5dc3");
    synthetic(0x29b0, "x64_rc8_super_dbl", "f2410f104708c3"); // movsd xmm0,[r15+8]; ret
    var subDbl = synthetic(0x29c0, "x64_rc8_sub_dbl", "554889e5ffd04889ec5dc3");
    synthetic(0x29e0, "x64_rc8_super_void", "c3");
    var subVoid = synthetic(0x29f0, "x64_rc8_sub_void", "554889e5ffd04889ec5dc3");

    facts.add(root.add(50 * 8), "{\"kind\":\"Class\",\"object\":{\"refId\":50,\"classId\":102,\"superTypeRefId\":1}}");
    facts.add(root.add(51 * 8), "{\"type\":{\"refId\":51,\"cid\":49},\"typeClassRef\":50}");
    facts.add(root.add(52 * 8), "{\"kind\":\"Class\",\"object\":{\"refId\":52,\"classId\":190,\"superTypeRefId\":51}}");
    facts.add(root.add(53 * 8), "{\"type\":{\"refId\":53,\"cid\":49},\"typeClassRef\":52}");
    facts.add(root.add(54 * 8), "{\"kind\":\"Class\",\"object\":{\"refId\":54,\"classId\":200,\"superTypeRefId\":53}}");
    facts.add(root.add(56 * 8), "{\"signature\":{\"refId\":56,\"numFixed\":0,\"numOptional\":0,\"hasImplicit\":false,\"resultTypeRefId\":51}}");
    facts.add(root.add(57 * 8), "{\"kind\":\"Function\",\"functionInfo\":{\"refId\":57,\"ownerRefId\":0,\"nameRefId\":60,\"signatureRefId\":1,\"isStatic\":true,\"hasThis\":false,\"role\":\"FieldInitializer\"}}");
    DartObjectGraph.link(p, root.add(57 * 8), fieldInit.getEntryPoint(), RefType.DATA);
    facts.add(root.add(58 * 8), "{\"kind\":\"Function\",\"functionInfo\":{\"refId\":58,\"ownerRefId\":0,\"nameRefId\":60,\"signatureRefId\":56,\"isStatic\":false,\"hasThis\":false,\"role\":\"ClosureFunction\"}}");
    DartObjectGraph.link(p, root.add(58 * 8), extClosure.getEntryPoint(), RefType.DATA);
    for (int r = 60; r <= 62; r++) facts.add(root.add(r * 8), "{\"kind\":\"String\"}");
    long[][] methods = {
        {70, 52, 60, 240, 0x2980}, {71, 54, 60, 250, 0x2990},
        {72, 52, 61, 250, 0x29b0}, {73, 54, 61, 260, 0x29c0},
        {74, 52, 62, 260, 0x29e0}, {75, 54, 62, 270, 0x29f0},
    };
    for (int i = 0; i < methods.length; i++) {
      long fnRef = methods[i][0], clsRef = methods[i][1], nameRef = methods[i][2],
          slot = methods[i][3], codeOff = methods[i][4];
      long dciRef = 80 + i;
      facts.add(root.add(fnRef * 8), "{\"kind\":\"Function\",\"functionInfo\":{\"refId\":" + fnRef
          + ",\"ownerRefId\":" + clsRef + ",\"nameRefId\":" + nameRef
          + ",\"signatureRefId\":1,\"isStatic\":false,\"hasThis\":true,\"role\":\"GetterFunction\"}}");
      DartObjectGraph.link(p, root.add(fnRef * 8), toAddr(codeOff), RefType.DATA);
      DartObjectGraph.link(p, root.add(fnRef * 8), root.add(clsRef * 8), RefType.DATA);
      DartObjectGraph.link(p, root.add(fnRef * 8), root.add(nameRef * 8), RefType.DATA);
      facts.add(root.add(dciRef * 8), "{\"kind\":\"DispatchCodeIndex\",\"index\":" + slot
          + ",\"name\":\"dispatch[" + slot + "]\",\"target\":\"" + toAddr(codeOff) + "\"}");
      DartObjectGraph.link(p, root.add(dciRef * 8), toAddr(codeOff), RefType.DATA);
    }

    var entries = new AddressSet();
    for (var f : new Function[] {fwdWrap, fwdOk, fwdFpNeg, smiStack,
        fieldInit, extCallee, subWord, subDbl, subVoid}) {
      entries.add(f.getEntryPoint());
    }
    var log = new MessageLog();
    require(new DartAbiAnalyzer().added(p, entries, monitor, log), log.toString());

    var fwdSig = overrideSignature(0x2892);
    require(fwdSig != null && "__dart_args_2".equals(fwdSig.getCallingConventionName())
        && fwdSig.getArguments().length == 3,
        "x64 forwarding descriptor wrapper must recover __dart_args_2: " + fwdSig);
    require(overrideSignature(0x28c6) == null,
        "x64 forwarding descriptor call with prepared XMM0 must NOT install CPU-only __dart_args_2");
    var smiSig = overrideSignature(0x2905);
    require(smiSig != null && "__dart_args_0".equals(smiSig.getCallingConventionName())
        && smiSig.getArguments().length == 2
        && "receiver".equals(smiSig.getArguments()[1].getName()),
        "x64 Smi-guarded stack descriptor GDT failed: " + smiSig);

    var word = DartTarget.wordResult(p);
    var dbl = DartTarget.resultStorage(p, DoubleDataType.dataType);
    require(fieldInit.getReturn().getVariableStorage().equals(word),
        "x64 FieldInitializer indirect tail must recover RAX word: "
            + fieldInit.getPrototypeString(false, true));
    require(extCallee.getReturn().getVariableStorage().equals(word),
        "x64 callee tail-returned by non-void ClosureFunction must recover RAX word: "
            + extCallee.getPrototypeString(false, true));
    require(subWord.getReturn().getVariableStorage().equals(word),
        "x64 GDT ancestor word override must recover RAX word: "
            + subWord.getPrototypeString(false, true));
    require(subDbl.getReturn().getVariableStorage().equals(dbl)
        && subDbl.getReturnType() instanceof DoubleDataType,
        "x64 GDT ancestor double override must recover XMM0 double: "
            + subDbl.getPrototypeString(false, true));
    require(subVoid.getReturn().getVariableStorage().isUnassignedStorage(),
        "x64 GDT ancestor void override must stay void: "
            + subVoid.getPrototypeString(false, true));

    // --- RC-9: x64 SwitchableCall / UnlinkedCall (generic dyn:cast + negative mismatch) ---
    facts.add(root.add(90 * 8), "{\"integer\":1}");
    facts.add(root.add(91 * 8),
        "{\"serialized\":{\"refId\":91,\"cid\":91,\"references\":[40,42,90,90,90,40]}}");
    facts.add(root.add(92 * 8),
        "{\"callSite\":{\"kind\":\"UnlinkedCall\",\"selector\":\"dyn:cast\",\"descriptor\":\""
            + root.add(91 * 8) + "\"}}");
    facts.add(root.add(93 * 8),
        "{\"kind\":\"EMPTY\",\"index\":8,\"bits\":97,\"stableTaggedBits\":17,\"patchable\":true,\"poolRef\":42}");
    facts.add(root.add(94 * 8),
        "{\"kind\":\"TAGGED\",\"index\":9,\"bits\":1,\"stableTaggedBits\":17,\"patchable\":true,\"poolRef\":42}");
    DartObjectGraph.link(p, root.add(94 * 8), root.add(92 * 8), RefType.DATA);

    var swOk = synthetic(0x2a20, "x64_rc9_sw_ok",
        "554889e54883ec10488974240848893c24488b1424498b4f47498b5f4fffd14889ec5dc3");
    var swBad = synthetic(0x2a60, "x64_rc9_sw_bad_off",
        "554889e54883ec10488974240848893c24488b542408498b4f47498b5f4fffd14889ec5dc3");
    DartObjectGraph.link(p, toAddr(0x2a35), root.add(93 * 8), RefType.READ);
    DartObjectGraph.link(p, toAddr(0x2a39), root.add(94 * 8), RefType.READ);
    DartObjectGraph.link(p, toAddr(0x2a76), root.add(93 * 8), RefType.READ);
    DartObjectGraph.link(p, toAddr(0x2a7a), root.add(94 * 8), RefType.READ);

    var swEntries = new AddressSet();
    swEntries.add(swOk.getEntryPoint());
    swEntries.add(swBad.getEntryPoint());
    require(new DartAbiAnalyzer().added(p, swEntries, monitor, log), log.toString());

    var swSig = overrideSignature(0x2a3d);
    require(swSig != null && "__dart_stack_args".equals(swSig.getCallingConventionName())
        && swSig.getArguments().length == 2
        && "receiver".equals(swSig.getArguments()[0].getName())
        && "typeArguments".equals(swSig.getArguments()[1].getName()),
        "x64 SwitchableCall must recover __dart_stack_args(receiver, typeArguments): " + swSig);
    require("SwitchableCall: dyn:cast".equals(
        p.getListing().getComment(ghidra.program.model.listing.CommentType.PRE, toAddr(0x2a3d))),
        "x64 SwitchableCall must attach selector PRE comment");
    require(overrideSignature(0x2a7e) == null,
        "x64 SwitchableCall with wrong receiver stack offset must NOT match");

    // --- RC-10: x64 L2-stamped 0-param Setter must NOT be skipped by localCallGraph / Parameter ID ---
    // x64_rc10_setter: mov [rdi+0x17], rsi; mov rax, [r14+0x80]; ret
    var rc10Setter = synthetic(0x2aa0, "x64_rc10_setter", "48897717498b8680000000c3");
    // x64_rc10_caller (0x2ac0): push rbp; mov rbp,rsp; mov rsi,rdi; mov rdi,[r14+0x70]; call 0x2aa0; mov rsp,rbp; pop rbp; ret
    // 0x2ac0: 55 4889e5 4889fe 498b7e70 e8 (0x2aa0 - 0x2ad0 = -0x30 = d0ffffff) 4889ec 5d c3
    var rc10Caller = synthetic(0x2ac0, "x64_rc10_caller",
        "554889e54889fe498b7e70e8d0ffffff4889ec5dc3");
    var rc10Unrelated = synthetic(0x2af0, "x64_rc10_unrelated", "48897717c3");
    // 0x2b00: 55 4889e5 e8 (0x2af0 - 0x2b09 = -0x19 = e7ffffff) 4889ec 5d c3
    var rc10OtherCaller = synthetic(0x2b00, "x64_rc10_other_caller", "554889e5e8e7ffffff4889ec5dc3");
    facts.add(root.add(100 * 8),
        "{\"functionInfo\":{\"refId\":100,\"ownerRefId\":0,\"signatureRefId\":0,\"role\":\"SetterFunction\",\"hasThis\":true}}");
    DartObjectGraph.link(p, root.add(100 * 8), rc10Setter.getEntryPoint(), RefType.DATA);
    rc10Setter.setReturn(ghidra.program.model.data.VoidDataType.dataType,
        ghidra.program.model.listing.VariableStorage.VOID_STORAGE, SourceType.ANALYSIS);
    rc10Unrelated.setReturn(ghidra.program.model.data.VoidDataType.dataType,
        ghidra.program.model.listing.VariableStorage.VOID_STORAGE, SourceType.ANALYSIS);
    var rc10Scope = DartAbiAnalyzer.localCallGraph(p, rc10Caller, monitor, log);
    require(rc10Scope.contains(rc10Setter.getEntryPoint()),
        "x64 localCallGraph must include unanalyzed L2-stamped SetterFunction");
    var rc10NegScope = DartAbiAnalyzer.localCallGraph(p, rc10OtherCaller, monitor, log);
    require(!rc10NegScope.contains(rc10Unrelated.getEntryPoint()),
        "x64 localCallGraph must NOT touch unrelated ANALYSIS 0-param function");
    require(new DartAbiAnalyzer().added(p, rc10Scope, monitor, log), log.toString());
    require(rc10Setter.getParameterCount() == 2,
        "x64 L2-stamped setter must recover 2 params: " + rc10Setter.getPrototypeString(false, true));
    require(rc10Caller.getParameterCount() == 1,
        "x64 caller passing param to setter must keep its param: "
            + rc10Caller.getPrototypeString(false, true));

    // --- RC-11: x64 scalar offset matching RAM function address must NOT become a symbol ---
    // 0x2b20: mov rax, [r15+0x2a20]; ret  (0x2a20 is x64_rc9_sw_ok!)
    var rc11Fn = synthetic(0x2b20, "x64_rc11_pp_scalar", "498b87202a0000c3");
    String rc11C = decompile(rc11Fn);
    require(!rc11C.contains("x64_rc9_sw_ok"),
        "x64 scalar PP offset 0x2a20 must NOT turn into fake RAM symbol: " + rc11C);

    // --- RC-12: x64 cross-scope VM Code bridge + SubtypeTestCache / InstanceOf ABIs ---
    var stc6 = synthetic(0x2b30, "Stub_Subtype6TestCache", "4d8b4107493b10493b48084d8b4038c3");
    var stc2 = synthetic(0x2b48, "Stub_Subtype2TestCache", "4d8b4107493b004d8b4038c3");
    var instOf = synthetic(0x2b58, "Stub_InstanceOf", "498b8690000000c3");
    var vmRoot = p.getAddressFactory().getAddressSpace("OTHER").getAddress(0x100001000L);
    Object[][] rc12Specs = {
        {110, 111, 10, stc6.getEntryPoint(), "stub.Subtype6TestCache"},
        {112, 113, 11, stc2.getEntryPoint(), "stub.Subtype2TestCache"},
        {114, 115, 12, instOf.getEntryPoint(), "stub.InstanceOf"},
    };
    for (var s : rc12Specs) {
      int slotIdx = (int) s[0], bridgeIdx = (int) s[1], vmIdx = (int) s[2];
      Address target = (Address) s[3];
      String rootName = (String) s[4];
      Address slot = root.add(slotIdx * 8L);
      Address bridge = root.add(bridgeIdx * 8L);
      Address vmCode = vmRoot.add(vmIdx * 8L);
      Address vmRootRef = vmRoot.add((vmIdx + 100) * 8L);
      facts.add(slot, "{\"poolRef\":42,\"index\":" + slotIdx + ",\"bits\":17,\"kind\":\"TAGGED\",\"refId\":"
          + vmIdx + ",\"imm\":0,\"stableTaggedBits\":17,\"patchable\":false}");
      facts.add(vmCode, "{\"kind\":\"Code\",\"object\":{\"refId\":" + vmIdx + ",\"ownerRef\":0}}");
      facts.add(vmRootRef, "{\"kind\":\"RootReference\",\"name\":\"" + rootName + "\",\"value\":" + vmIdx + "}");
      DartObjectGraph.link(p, slot, bridge, RefType.DATA);
      DartObjectGraph.link(p, bridge, vmCode, RefType.DATA);
      DartObjectGraph.link(p, vmCode, target, RefType.DATA);
      DartObjectGraph.link(p, vmRootRef, vmCode, RefType.DATA);
    }
    var rc12Caller6 = synthetic(0x2b60, "x64_rc12_caller6",
        "554889e54889f84889f1498b96800000004d8b4f574d8b5f5f41ff53074d3b8680000000750a4d8b5f6741ff5307eb034c89c04889ec5dc3");
    var rc12Caller2 = synthetic(0x2ba0, "x64_rc12_caller2",
        "554889e54889f84d8b4f574d8b5f6f41ff53074c89c04889ec5dc3");
    DartObjectGraph.link(p, toAddr(0x2b75), root.add(110 * 8L), RefType.READ);
    DartObjectGraph.link(p, toAddr(0x2b86), root.add(114 * 8L), RefType.READ);
    DartObjectGraph.link(p, toAddr(0x2bab), root.add(112 * 8L), RefType.READ);

    var rc12Entries = new AddressSet();
    rc12Entries.add(rc12Caller6.getEntryPoint());
    rc12Entries.add(rc12Caller2.getEntryPoint());
    require(new DartAbiAnalyzer().added(p, rc12Entries, monitor, log), log.toString());

    var stc6Sig = overrideSignature(0x2b79);
    require(stc6Sig != null && "__dart_subtype_cache".equals(stc6Sig.getCallingConventionName())
        && stc6Sig.getArguments().length == 4,
        "x64 Subtype6TestCache must recover 4-arg __dart_subtype_cache: " + stc6Sig);
    var instOfSig = overrideSignature(0x2b8a);
    require(instOfSig != null && "__dart_instance_of".equals(instOfSig.getCallingConventionName())
        && instOfSig.getArguments().length == 5,
        "x64 InstanceOf must recover 5-arg __dart_instance_of: " + instOfSig);
    var stc2Sig = overrideSignature(0x2baf);
    require(stc2Sig != null && "__dart_subtype_cache".equals(stc2Sig.getCallingConventionName())
        && stc2Sig.getArguments().length == 2,
        "x64 Subtype2TestCache must recover 2-arg __dart_subtype_cache (not 4): " + stc2Sig);
    String rc12C = decompile(rc12Caller6);
    require(!rc12C.contains("extraout_R8"),
        "x64 Subtype6TestCache caller must have zero extraout_R8: " + rc12C);

    // --- RC-13: x64 infinite-loop async function (InitAsync @ 0x1600, Await @ 0x1640) ---
    // 0x2bc0: 55 (1) 4889e5 (3) 4883ec18 (4) = 8B -> 0x2bc8: e8 (0x1600-0x2bcd = ffffea33 -> 33eaffff)
    // 0x2bcd: e8 (0x1640-0x2bd2 = ffffea6e -> 6eeaffff) eb f9 (jmp 0x2bcd)
    var rc13AsyncLoop = synthetic(0x2bc0, "x64_rc13_async_loop",
        "554889e54883ec18e833eaffffe86eeaffffebf9");
    // 0x2be0: 55 4889e5 eb fe (jmp self)
    var rc13PlainLoop = synthetic(0x2be0, "x64_rc13_plain_loop", "554889e5ebfe");
    // Simulate a legacy database where the infinite-loop async function was
    // previously stamped noReturn=true and void (VOID_STORAGE) by ANALYSIS.
    rc13AsyncLoop.setNoReturn(true);
    rc13AsyncLoop.setReturn(ghidra.program.model.data.VoidDataType.dataType,
        ghidra.program.model.listing.VariableStorage.VOID_STORAGE, SourceType.ANALYSIS);
    var noRetProp = p.getUsrPropertyManager().getStringPropertyMap("ghidart.L1.noReturns");
    if (noRetProp == null) {
      noRetProp = p.getUsrPropertyManager().createStringPropertyMap("ghidart.L1.noReturns");
    }
    noRetProp.add(rc13AsyncLoop.getEntryPoint(), "true");
    var rc13Entries = new AddressSet();
    rc13Entries.add(rc13AsyncLoop.getEntryPoint());
    rc13Entries.add(rc13PlainLoop.getEntryPoint());
    require(new DartAbiAnalyzer().added(p, rc13Entries, monitor, log), log.toString());
    require(!rc13AsyncLoop.hasNoReturn(),
        "x64 infinite-loop async function with SuspendStub must NOT be marked noReturn");
    require(rc13AsyncLoop.getReturn().getVariableStorage().equals(word),
        "x64 infinite-loop async function must recover RAX word Future return: "
            + rc13AsyncLoop.getPrototypeString(false, true));
    require(rc13PlainLoop.hasNoReturn(),
        "x64 plain non-async infinite loop must stay noReturn");
    var plainStorage = rc13PlainLoop.getReturn().getVariableStorage();
    require(plainStorage.isVoidStorage() || plainStorage.isUnassignedStorage(),
        "x64 plain non-async infinite loop must stay void/unassigned: "
            + rc13PlainLoop.getPrototypeString(false, true));

    // --- RC-14: x64 stale ANALYSIS __thiscall double setter must heal to __dart ---
    var rc14Class = p.getSymbolTable().createClass(p.getGlobalNamespace(), "x64_rc14_lib_dart", SourceType.ANALYSIS);
    // 0x2c00: push rbp; mov rbp,rsp; addsd xmm1,xmm1; movsd [r14+0x80],xmm1; mov rsp,rbp; pop rbp; ret
    var rc14Setter = synthetic(0x2c00, "x64_rc14_set_dilation",
        "554889e5f20f58c9f2410f118e800000004889ec5dc3");
    rc14Setter.setParentNamespace(rc14Class);
    rc14Setter.setCallingConvention("__thiscall");
    rc14Setter.setReturn(ghidra.program.model.data.VoidDataType.dataType,
        ghidra.program.model.listing.VariableStorage.VOID_STORAGE, SourceType.ANALYSIS);
    // 0x2c20: push rbp; mov rbp,rsp; movsd xmm1,[rdi+8]; call 0x2c00; mov rsp,rbp; pop rbp; ret
    // 0x2c20: 55 (1) 4889e5 (3) f20f104f08 (5) -> 0x2c29: e8 (0x2c00-0x2c2e=-0x2e=d2ffffff) 4889ec 5d c3
    var rc14Caller = synthetic(0x2c20, "x64_rc14_caller",
        "554889e5f20f104f08e8d2ffffff4889ec5dc3");
    var rc14User = synthetic(0x2c40, "x64_rc14_user_thiscall",
        "554889e5f2410f1186800000004889ec5dc3");
    rc14User.setParentNamespace(rc14Class);
    rc14User.setCallingConvention("__thiscall");
    rc14User.setSignatureSource(SourceType.USER_DEFINED);
    var rc14Scope = DartAbiAnalyzer.localCallGraph(p, rc14Caller, monitor, log);
    require(rc14Scope.contains(rc14Setter.getEntryPoint()),
        "x64 localCallGraph must include stale ANALYSIS __thiscall callee");
    rc14Scope.add(rc14User.getEntryPoint());
    require(new DartAbiAnalyzer().added(p, rc14Scope, monitor, log), log.toString());
    require("__dart".equals(rc14Setter.getCallingConventionName())
        && rc14Setter.getParameterCount() == 1
        && rc14Setter.getParameter(0).getDataType() instanceof ghidra.program.model.data.DoubleDataType,
        "x64 stale __thiscall double setter must heal to __dart(double): "
            + rc14Setter.getPrototypeString(false, true));
    require("__thiscall".equals(rc14User.getCallingConventionName()),
        "x64 USER_DEFINED __thiscall must be preserved");

    // --- RC-15: x64 Stub_DoubleToInteger ((double XMM0_Qa) -> word RAX) ---
    var rc15Stub = synthetic(0x2c60, "Stub_DoubleToInteger",
        "554889e5f2410f118658080000b8020000004889ec5dc3");
    Address rc15Code = vmRoot.add(20 * 8L);
    Address rc15Root = vmRoot.add(120 * 8L);
    facts.add(rc15Code, "{\"kind\":\"Code\",\"object\":{\"refId\":20,\"ownerRef\":0}}");
    facts.add(rc15Root, "{\"kind\":\"RootReference\",\"name\":\"stub.DoubleToInteger\",\"value\":20}");
    DartObjectGraph.link(p, rc15Code, rc15Stub.getEntryPoint(), RefType.DATA);
    DartObjectGraph.link(p, rc15Root, rc15Code, RefType.DATA);
    // 0x2c80: push rbp; mov rbp,rsp; movsd xmm0,[rdi+7]; call 0x2c60; mov rsp,rbp; pop rbp; ret
    var rc15Caller = synthetic(0x2c80, "x64_rc15_d2i_caller",
        "554889e5f20f104707e8d2ffffff4889ec5dc3");
    require(new DartAbiAnalyzer().added(
        p, new AddressSet(rc15Caller.getEntryPoint()), monitor, log), log.toString());
    var rc15Sig = overrideSignature(0x2c89);
    require(rc15Sig != null && "__dart_double_to_int".equals(rc15Sig.getCallingConventionName())
        && rc15Sig.getArguments().length == 1
        && rc15Sig.getArguments()[0].getDataType() instanceof ghidra.program.model.data.DoubleDataType,
        "x64 Stub_DoubleToInteger must recover __dart_double_to_int(double): " + rc15Sig);

    // --- RC-16: x64 inline TypeTestingStub (Form A static pool Type + Form B dynamic TypeParam) ---
    var rc16Tts = synthetic(0x2ca0, "TypeTestingStub_Rc16", "c3");
    Address rc16Slot = root.add(120 * 8L);
    Address rc16Type = root.add(121 * 8L);
    Address rc16Code = root.add(122 * 8L);
    Address rc16Cache = root.add(123 * 8L);
    facts.add(rc16Slot, "{\"poolRef\":42,\"index\":120,\"bits\":17,\"kind\":\"TAGGED\",\"refId\":121,\"imm\":0,\"stableTaggedBits\":17,\"patchable\":false}");
    facts.add(rc16Type, "{\"type\":{\"refId\":121,\"cid\":49,\"refs\":[122]}}");
    facts.add(rc16Code, "{\"kind\":\"Code\",\"object\":{\"refId\":122,\"ownerRef\":121}}");
    facts.add(rc16Cache, "{\"poolRef\":42,\"index\":123,\"bits\":1,\"kind\":\"TAGGED\",\"refId\":1,\"imm\":0,\"stableTaggedBits\":17,\"patchable\":true}");
    DartObjectGraph.link(p, rc16Slot, rc16Type, RefType.DATA);
    DartObjectGraph.link(p, rc16Type, rc16Code, RefType.DATA);
    DartObjectGraph.link(p, rc16Code, rc16Tts.getEntryPoint(), RefType.DATA);
    // 0x2cb0: push rbp; mov rbp,rsp; mov rax,rdi; mov rbx,[r15+0x70]; mov r9,[r15+0x78]; call [rbx+7]; mov rsp,rbp; pop rbp; ret
    var rc16Static = synthetic(0x2cb0, "x64_rc16_static_tts",
        "554889e54889f8498b9f700000004d8b4f78ff53074889ec5dc3");
    DartObjectGraph.link(p, toAddr(0x2cb7), rc16Slot, RefType.READ);
    DartObjectGraph.link(p, toAddr(0x2cbe), rc16Cache, RefType.READ);
    // 0x2cd0: push rbp; mov rbp,rsp; mov rax,rdi; mov r10,[rdx+0x27]; mov rbx,[r15+0x70]; mov r9,[r15+0x78]; call [r10+7]; mov rsp,rbp; pop rbp; ret
    var rc16Dynamic = synthetic(0x2cd0, "x64_rc16_dynamic_tts",
        "554889e54889f84c8b5227498b9f700000004d8b4f7841ff52074889ec5dc3");
    DartObjectGraph.link(p, toAddr(0x2cdb), rc16Slot, RefType.READ);
    DartObjectGraph.link(p, toAddr(0x2ce2), rc16Cache, RefType.READ);
    var rc16Entries = new AddressSet();
    rc16Entries.add(rc16Static.getEntryPoint());
    rc16Entries.add(rc16Dynamic.getEntryPoint());
    require(new DartAbiAnalyzer().added(p, rc16Entries, monitor, log), log.toString());
    boolean sawRc16StaticRef = false;
    for (var ref : p.getReferenceManager().getReferencesFrom(toAddr(0x2cc2))) {
      if (ref.getToAddress().equals(rc16Tts.getEntryPoint())
          && ref.getReferenceType() == RefType.CALL_OVERRIDE_UNCONDITIONAL) {
        sawRc16StaticRef = true;
      }
    }
    require(sawRc16StaticRef, "x64 static inline TTS must install CALL_OVERRIDE_UNCONDITIONAL");
    var rc16DynSig = overrideSignature(0x2ce6);
    require(rc16DynSig != null && "__dart_type_test".equals(rc16DynSig.getCallingConventionName())
        && rc16DynSig.getArguments().length == 2,
        "x64 dynamic inline TTS must recover 2-arg __dart_type_test(instance, dst_type): " + rc16DynSig);

    // --- RC-17: x64 pass-through register GDT arg recovery (positive + spilled counterexample) ---
    // 0x2d00: push rbp; mov rbp,rsp; mov rdi,[rdi+7]; mov ecx,[rdi-1]; shr ecx,12; mov rax,[r14+0x60]; call [rax+rcx*8+0x20]; mov rsp,rbp; pop rbp; ret
    var rc17Wrap = synthetic(0x2d00, "x64_rc17_gdt_passthrough",
        "554889e5488b7f078b4fffc1e90c498b4660ff54c8204889ec5dc3");
    // 0x2d20: push rbp; mov rbp,rsp; mov rsi,0x2a; call 0x2d00; mov rsp,rbp; pop rbp; ret
    // 0x2d20: 55 (1) 4889e5 (3) 48c7c62a000000 (7) -> 0x2d2b: e8 (0x2d00-0x2d30=-0x30=d0ffffff) 4889ec 5d c3
    var rc17Caller = synthetic(0x2d20, "x64_rc17_caller",
        "554889e548c7c62a000000e8d0ffffff4889ec5dc3");
    // Counterexample 0x2d40: push rbp; mov rbp,rsp; sub rsp,0x10; mov [rbp-8],rsi; mov rdi,[rdi+7]; mov ecx,[rdi-1]; shr ecx,12; mov rax,[r14+0x60]; call [rax+rcx*8+0x20]; mov rax,[rbp-8]; mov rsp,rbp; pop rbp; ret
    // 0x2d40: 55(1) 4889e5(3) 4883ec10(4) 488975f8(4) 488b7f07(4) 8b4fff(3) c1e90c(3) 498b4660(4) -> 0x2d5a: ff54c820(4) 488b45f8(4) 4889ec(3) 5d(1) c3(1)
    var rc17Spilled = synthetic(0x2d40, "x64_rc17_gdt_spilled_rsi",
        "554889e54883ec10488975f8488b7f078b4fffc1e90c498b4660ff54c820488b45f84889ec5dc3");
    // 0x2d70: push rbp; mov rbp,rsp; mov rsi,0x2a; call 0x2d40; mov rsp,rbp; pop rbp; ret
    // 0x2d70: 55(1) 4889e5(3) 48c7c62a000000(7) -> 0x2d7b: e8 (0x2d40-0x2d80=-0x40=c0ffffff) 4889ec 5d c3
    var rc17SpillCaller = synthetic(0x2d70, "x64_rc17_spill_caller",
        "554889e548c7c62a000000e8c0ffffff4889ec5dc3");
    var rc17Entries = new AddressSet();
    rc17Entries.add(rc17Wrap.getEntryPoint());
    rc17Entries.add(rc17Caller.getEntryPoint());
    rc17Entries.add(rc17Spilled.getEntryPoint());
    rc17Entries.add(rc17SpillCaller.getEntryPoint());
    require(new DartAbiAnalyzer().added(p, rc17Entries, monitor, log), log.toString());
    require(rc17Wrap.getParameterCount() == 2,
        "x64 pass-through GDT wrapper must recover 2 params (receiver + forwarded RSI): "
            + rc17Wrap.getPrototypeString(false, true));
    var rc17SpillSig = overrideSignature(0x2d5a);
    require(rc17SpillSig != null && rc17SpillSig.getArguments().length == 1,
        "x64 spilled RSI before GDT call must stay 1-arg (not pass-through): " + rc17SpillSig);

    // --- RC-18: x64 async Future<Never> with overridden 2-flow CALL Stub_Await + stale VOID ---
    // 0x2da0: push rbp; mov rbp,rsp; sub rsp,0x18; call 0x1600 (InitAsync); call 0x1640 (Await);
    //         [5-byte epilogue skipped via setFallThrough(0x2db7): mov rsp,rbp; pop rbp; ret]; int3
    var rc18ExitApp = synthetic(0x2da0, "x64_rc18_exit_app",
        "554889e54883ec18e853e8ffffe88ee8ffff4889ec5dc3cc");
    var rc18Dis = new ghidra.app.cmd.disassemble.DisassembleCommand(
        toAddr(0x2db7), new AddressSet(toAddr(0x2db7), toAddr(0x2db7)), true);
    rc18Dis.enableCodeAnalysis(false);
    rc18Dis.applyTo(p, monitor);
    rc18ExitApp.setBody(rc18ExitApp.getBody().union(new AddressSet(toAddr(0x2db7), toAddr(0x2db7))));
    p.getListing().getInstructionAt(toAddr(0x2dad)).setFallThrough(toAddr(0x2db7));
    require(p.getListing().getInstructionAt(toAddr(0x2dad)).getFlows().length == 2,
        "x64 CALL Stub_Await with fallthrough override must have 2 flows");
    rc18ExitApp.setNoReturn(true);
    rc18ExitApp.setReturn(ghidra.program.model.data.VoidDataType.dataType,
        ghidra.program.model.listing.VariableStorage.VOID_STORAGE, SourceType.ANALYSIS);
    noRetProp.add(rc18ExitApp.getEntryPoint(), "true");
    // 0x2dd0: push rbp; mov rbp,rsp; call 0x2da0; mov rsp,rbp; pop rbp; ret
    var rc18Caller = synthetic(0x2dd0, "x64_rc18_caller",
        "554889e5e8c7ffffff4889ec5dc3");
    var rc18Scope = DartAbiAnalyzer.localCallGraph(p, rc18Caller, monitor, log);
    require(rc18Scope.contains(rc18ExitApp.getEntryPoint()),
        "x64 localCallGraph must include stale ANALYSIS VOID async callee");
    require(new DartAbiAnalyzer().added(p, rc18Scope, monitor, log), log.toString());
    require(!rc18ExitApp.hasNoReturn() && rc18ExitApp.getReturn().getVariableStorage().equals(word),
        "x64 async Future<Never> with 2-flow Stub_Await must clear noReturn & recover RAX: "
            + rc18ExitApp.getPrototypeString(false, true));

    // --- RC-19: x64 virtual tail override inherits RAX from locally-reading alloc sibling ---
    // 0x2df0: mov eax, 0x11; ret
    var rc19Alloc = synthetic(0x2df0, "x64_rc19_alloc_stub", "b811000000c3");
    rc19Alloc.setReturn(ghidra.program.model.data.Undefined8DataType.dataType, word, SourceType.ANALYSIS);
    rc19Alloc.setSignatureSource(SourceType.DEFAULT);
    // 0x2e00: push rbp; mov rbp,rsp; call 0x2df0; mov [rax+7],rdi; mov rsp,rbp; pop rbp; ret
    // 0x2e00: 55(1) 4889e5(3) -> 0x2e04: e8 (0x2df0-0x2e09=-0x19=e7ffffff) 48897807 4889ec 5d c3
    var rc19SibAlloc = synthetic(0x2e00, "x64_rc19_sib_alloc_build",
        "554889e5e8e7ffffff488978074889ec5dc3");
    // 0x2e20: push rbp; mov rbp,rsp; mov r10,[rdi+0xf]; call r10; mov rsp,rbp; pop rbp; ret
    var rc19TailBuild = synthetic(0x2e20, "x64_rc19_tail_build",
        "554889e54c8b570f41ffd24889ec5dc3");
    // 0x2e40: push rbp; mov rbp,rsp; mov [rsi+7],rdi; mov rsp,rbp; pop rbp; ret
    var rc19VoidSib = synthetic(0x2e40, "x64_rc19_void_sib",
        "554889e548897e074889ec5dc3");
    // 0x2e60: push rbp; mov rbp,rsp; mov r10,[rdi+0xf]; call r10; mov rsp,rbp; pop rbp; ret
    var rc19VoidTail = synthetic(0x2e60, "x64_rc19_void_tail",
        "554889e54c8b570f41ffd24889ec5dc3");
    facts.add(root.add(130 * 8L), "{\"kind\":\"Class\",\"object\":{\"refId\":130,\"classId\":1,\"superTypeRefId\":1}}");
    facts.add(root.add(131 * 8L), "{\"type\":{\"refId\":131,\"cid\":49},\"typeClassRef\":130}");
    facts.add(root.add(132 * 8L), "{\"kind\":\"Class\",\"object\":{\"refId\":132,\"classId\":900,\"superTypeRefId\":131}}");
    facts.add(root.add(133 * 8L), "{\"type\":{\"refId\":133,\"cid\":49},\"typeClassRef\":132}");
    facts.add(root.add(134 * 8L), "{\"kind\":\"Class\",\"object\":{\"refId\":134,\"classId\":910,\"superTypeRefId\":133}}");
    facts.add(root.add(135 * 8L), "{\"kind\":\"Class\",\"object\":{\"refId\":135,\"classId\":911,\"superTypeRefId\":133}}");
    facts.add(root.add(136 * 8L), "{\"kind\":\"Class\",\"object\":{\"refId\":136,\"classId\":912,\"superTypeRefId\":133}}");
    facts.add(root.add(137 * 8L), "{\"kind\":\"Class\",\"object\":{\"refId\":137,\"classId\":913,\"superTypeRefId\":133}}");
    facts.add(root.add(138 * 8L), "{\"kind\":\"String\"}");
    facts.add(root.add(139 * 8L), "{\"kind\":\"String\"}");
    long[][] rc19Methods = {
        {140, 134, 138, 1910, 0x2e00}, {141, 135, 138, 1911, 0x2e20},
        {142, 136, 139, 2912, 0x2e40}, {143, 137, 139, 2913, 0x2e60},
    };
    for (int i = 0; i < rc19Methods.length; i++) {
      long fnRef = rc19Methods[i][0], clsRef = rc19Methods[i][1], nameRef = rc19Methods[i][2],
          slot = rc19Methods[i][3], codeOff = rc19Methods[i][4];
      long dciRef = 150 + i;
      facts.add(root.add(fnRef * 8L), "{\"kind\":\"Function\",\"functionInfo\":{\"refId\":" + fnRef
          + ",\"ownerRefId\":" + clsRef + ",\"nameRefId\":" + nameRef
          + ",\"signatureRefId\":1,\"isStatic\":false,\"hasThis\":true,\"role\":\"RegularFunction\"}}");
      DartObjectGraph.link(p, root.add(fnRef * 8L), toAddr(codeOff), RefType.DATA);
      DartObjectGraph.link(p, root.add(fnRef * 8L), root.add(clsRef * 8L), RefType.DATA);
      DartObjectGraph.link(p, root.add(fnRef * 8L), root.add(nameRef * 8L), RefType.DATA);
      facts.add(root.add(dciRef * 8L), "{\"kind\":\"DispatchCodeIndex\",\"index\":" + slot
          + ",\"name\":\"dispatch[" + slot + "]\",\"target\":\"" + toAddr(codeOff) + "\"}");
      DartObjectGraph.link(p, root.add(dciRef * 8L), toAddr(codeOff), RefType.DATA);
    }
    var rc19Entries = new AddressSet();
    rc19Entries.add(rc19TailBuild.getEntryPoint());
    rc19Entries.add(rc19VoidTail.getEntryPoint());
    require(new DartAbiAnalyzer().added(p, rc19Entries, monitor, log), log.toString());
    require(rc19TailBuild.getReturn().getVariableStorage().equals(word),
        "x64 virtual tail override must inherit RAX word from locally-reading alloc sibling: "
            + rc19TailBuild.getPrototypeString(false, true));
    var rc19VoidStorage = rc19VoidTail.getReturn().getVariableStorage();
    require(rc19VoidStorage.isVoidStorage() || rc19VoidStorage.isUnassignedStorage(),
        "x64 virtual tail override with void NULL-returning sibling must stay void: "
            + rc19VoidTail.getPrototypeString(false, true));

    // --- Round 1 (0.6.3): x64 floating-point return recovery & partial register write rejection ---
    var fpStorage = DartTarget.resultStorage(p, ghidra.program.model.data.DoubleDataType.dataType);
    // 0x2e80: cmp rdi, 0 (48 83 ff 00); jne +6 (75 06); xorpd xmm0, xmm0 (66 0f 57 c0); ret (c3);
    //         movsd xmm0, [rdi+7] (f2 0f 10 47 07); ret (c3)
    var x64FpCallee = synthetic(0x2e80, "x64_r1_fp_callee",
        "4883ff007506660f57c0c3f20f104707c3");
    // 0x2ea0: push rbp (55); mov rbp,rsp (48 89 e5); call 0x2e80 (e8 d7 ff ff ff);
    //         mulsd xmm1, xmm0 (f2 0f 59 c8); mov rsp,rbp (48 89 ec); pop rbp (5d); ret (c3)
    var x64FpCaller = synthetic(0x2ea0, "x64_r1_fp_caller",
        "554889e5e8d7fffffff20f59c84889ec5dc3");
    require(new DartAbiAnalyzer().added(p, new AddressSet(x64FpCallee.getEntryPoint()), monitor, log),
        log.toString());
    require(x64FpCallee.getReturn().getVariableStorage().equals(fpStorage)
        && x64FpCallee.getReturnType() instanceof ghidra.program.model.data.DoubleDataType,
        "x64 XORPD-zeroed double callee must recover double return standalone: "
            + x64FpCallee.getPrototypeString(false, true));

    // Partial register write rejection: `mov sil, 1` (40 b6 01) must NOT make RSI a prepared 64-bit arg,
    // whereas `mov esi, 1` (be 01 00 00 00) DOES zero-extend to full 64-bit RSI.
    // 0x2ec0: push rbp; mov rbp,rsp; mov sil,1; mov ecx,[rdi-1]; shr ecx,12; mov rax,[r14+0x60]; call [rax+rcx*8+0x20]; pop rbp; ret
    var partialArgFn = synthetic(0x2ec0, "x64_r1_partial_arg",
        "554889e540b6018b4fffc1e90c498b4660ff54c8205dc3");
    // 0x2ee0: push rbp; mov rbp,rsp; mov esi,1; mov ecx,[rdi-1]; shr ecx,12; mov rax,[r14+0x60]; call [rax+rcx*8+0x20]; pop rbp; ret
    var full32ArgFn = synthetic(0x2ee0, "x64_r1_full32_arg",
        "554889e5be010000008b4fffc1e90c498b4660ff54c8205dc3");
    var r1ArgSet = new AddressSet();
    r1ArgSet.add(partialArgFn.getEntryPoint());
    r1ArgSet.add(full32ArgFn.getEntryPoint());
    require(new DartValueAnalyzer().analyzeFunctions(p, r1ArgSet, monitor, log), log.toString());
    var partialSig = overrideSignature(0x2ed1);
    require(partialSig != null && partialSig.getArguments().length == 1,
        "x64 partial 8-bit `mov sil, 1` must NOT be inferred as a 64-bit GDT argument: " + partialSig);
    var full32Sig = overrideSignature(0x2ef3);
    require(full32Sig != null && full32Sig.getArguments().length == 2,
        "x64 zero-extending 32-bit `mov esi, 1` must be inferred as a 64-bit GDT argument: " + full32Sig);

    // --- Round 3 (0.6.3): x64 Dart AOT IndirectGotoInstr Int32 TypedData switch jump table ---
    // Table bytes at 0x2f80: 3 signed int32 offsets from 0x2f10 -> 0x2f30 (+0x20), 0x2f38 (+0x28), 0x2f40 (+0x30)
    p.getMemory().setInt(toAddr(0x2f80), 0x20);
    p.getMemory().setInt(toAddr(0x2f84), 0x28);
    p.getMemory().setInt(toAddr(0x2f88), 0x30);
    // 0x2f10: mov rcx, [r15+0x47] (49 8b 4f 47) [4B]
    // 0x2f14: movsxd rcx, dword ptr [rcx + rax*2 + 0x17] (48 63 4c 41 17) [5B]
    // 0x2f19: lea r11, [rip - 0x10] -> 0x2f10 (4c 8d 1d f0 ff ff ff) [7B]
    // 0x2f20: add r11, rcx (49 01 cb) [3B]
    // 0x2f23: jmp r11 (41 ff e3) [3B] -> ends at 0x2f25
    var x64SwFn = synthetic(0x2f10, "x64_r3_typeddata_switch",
        "498b4f4748634c41174c8d1df0ffffff4901cb41ffe3");
    // Case blocks at 0x2f30, 0x2f38, 0x2f40: mov eax, 0x10/0x20/0x30; ret (b8 XX 00 00 00 c3)
    p.getMemory().setBytes(toAddr(0x2f30), java.util.HexFormat.of().parseHex("b810000000c3"));
    p.getMemory().setBytes(toAddr(0x2f38), java.util.HexFormat.of().parseHex("b820000000c3"));
    p.getMemory().setBytes(toAddr(0x2f40), java.util.HexFormat.of().parseHex("b830000000c3"));
    String oldCids = p.getOptions("ghidart.L2").getString("ghidart.L2.isolate.cids", "{}");
    String tdCids = "\"typedData\":69,\"typedDataInt8ArrayCid\":112,\"typedDataCidStride\":4,\"byteDataViewCid\":168";
    p.getOptions("ghidart.L2").setString("ghidart.L2.isolate.cids",
        oldCids.endsWith("}") && oldCids.length() > 2
            ? oldCids.substring(0, oldCids.length() - 1) + "," + tdCids + "}"
            : "{" + tdCids + "}");
    Address tdRec = root.add(190 * 8L);
    Address tdSlot = root.add(191 * 8L);
    facts.add(tdRec, "{\"serialized\":{\"refId\":190,\"cid\":132,\"references\":[],"
        + "\"scalars\":[3,4,-1],\"dataOffset\":0,\"dataLength\":12}}");
    DartObjectGraph.link(p, tdRec, toAddr(0x2f80), RefType.DATA);
    facts.add(tdSlot, "{\"poolRef\":1,\"index\":8,\"bits\":17,\"kind\":\"TAGGED\","
        + "\"refId\":190,\"imm\":0,\"stableTaggedBits\":17,\"patchable\":false}");
    DartObjectGraph.link(p, tdSlot, tdRec, RefType.DATA);
    DartObjectGraph.link(p, toAddr(0x2f10), tdSlot, RefType.READ);
    require(new DartAbiAnalyzer().added(p, new AddressSet(x64SwFn.getEntryPoint()), monitor, log),
        log.toString());
    require(p.getListing().getInstructionAt(toAddr(0x2f23)).getFlows().length == 3,
        "x64 TypedData switch must install all 3 COMPUTED_JUMP flows");
    String x64SwC = decompile(x64SwFn);
    require(x64SwC.contains("switch(") && x64SwC.contains("0x10") && x64SwC.contains("0x20")
        && x64SwC.contains("0x30") && !x64SwC.contains("Could not recover jumptable"),
        "x64 TypedData switch must decompile all 3 cases without warning:\n" + x64SwC);

    // --- Round 5 (0.6.3): Win64 ELF C-leaf ABI (shadow space + shared int/FP slots)
    //     and C-frame alignment safety (reject observed aligned RSP) ---
    // Win64 mixed args: slot 0 = RCX (int), slot 1 = XMM1 (double), shadow space SUB RSP, 0x20!
    // 0x2fa0: push rbp (55); mov rbp,rsp (48 89 e5); and rsp,-0x10 (48 83 e4 f0);
    //         sub rsp,0x20 (48 83 ec 20);
    //         mov ecx, 7 (b9 07 00 00 00); movsd xmm1, [rdi+7] (f2 0f 10 4f 07);
    //         call r10 (41 ff d2);
    //         mov rsp,rbp (48 89 ec); pop rbp (5d); ret (c3)
    var win64Mixed = synthetic(0x2fa0, "x64_r5_win64_mixed_leaf",
        "554889e54883e4f04883ec20b907000000f20f104f0741ffd24889ec5dc3");
    // Counterexample: aligned RSP observed via `lea rcx, [rsp+8]` (48 8d 4c 24 08) -> must reject!
    // 0x2fd0: push rbp (55); mov rbp,rsp (48 89 e5); and rsp,-0x10 (48 83 e4 f0);
    //         sub rsp,0x20 (48 83 ec 20); lea rcx,[rsp+8] (48 8d 4c 24 08);
    //         call r10 (41 ff d2); mov rsp,rbp (48 89 ec); pop rbp (5d); ret (c3)
    var alignedObserved = synthetic(0x2fd0, "x64_r5_aligned_rsp_observed",
        "554889e54883e4f04883ec20488d4c240841ffd24889ec5dc3");
    var r5Set = new AddressSet();
    r5Set.add(win64Mixed.getEntryPoint());
    r5Set.add(alignedObserved.getEntryPoint());
    require(new DartAbiAnalyzer().added(p, r5Set, monitor, log), log.toString());
    var win64Sig = overrideSignature(0x2fb6);
    require(win64Sig != null && "__dart_leaf_c_win64".equals(win64Sig.getCallingConventionName())
        && win64Sig.getArguments().length == 2
        && win64Sig.getArguments()[1].getDataType() instanceof ghidra.program.model.data.DoubleDataType,
        "Win64 ELF C-leaf with shadow space + (RCX, XMM1) must recover __dart_leaf_c_win64(arg1, double): "
            + win64Sig);
    require(!ghidart.analysis.DartLeafCalls.isProvedAlign(p, toAddr(0x2fd4)),
        "x64 C-frame align must be rejected when aligned RSP is observed via LEA [RSP+8]");
    require(overrideSignature(0x2fe1) == null,
        "x64 C-leaf call observing aligned RSP must NOT install C-leaf override: "
            + overrideSignature(0x2fe1));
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

  private String overrideName(long site) {
    var signature = overrideSignature(site);
    return signature == null ? null : signature.getCallingConventionName();
  }

  private ghidra.program.model.listing.FunctionSignature overrideSignature(long site) {
    for (var symbol : currentProgram.getSymbolTable().getSymbols(toAddr(site))) {
      var override = HighFunctionDBUtil.readOverride(symbol);
      if (override != null) {
        return (ghidra.program.model.listing.FunctionSignature) override.getDataType();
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
