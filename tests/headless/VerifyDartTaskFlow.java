// Real task regressions with independent bytes and metadata fixtures.
// @category Dart
import ghidart.analysis.DartValueAnalyzer;
import ghidart.target.DartTarget;
import ghidart.snapshot.DartObjectGraph;
import ghidart.snapshot.DartProgramFacts;
import ghidart.analysis.DartConstantPool;
import ghidart.importer.B4aFacts;
import ghidra.app.plugin.assembler.Assemblers;
import ghidra.app.script.GhidraScript;
import ghidra.app.util.importer.MessageLog;
import ghidra.framework.options.ToolOptions;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.data.DoubleDataType;
import ghidra.program.model.lang.CompilerSpecID;
import ghidra.program.model.lang.LanguageID;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.SourceType;

public class VerifyDartTaskFlow extends GhidraScript {
  private ProgramDB p;
  private Address a(long n) {
    return p.getAddressFactory().getDefaultAddressSpace().getAddress(n);
  }
  private void verifyTarget() throws Exception {
    require(DartTarget.of(p) == DartTarget.ARM64, "wrong managed target");
    require(DartTarget.ARM64.matchesSnapshot(java.util.Set.of("arm64-sysv")), "ARM64 variant");
    require(!DartTarget.ARM64.matchesSnapshot(java.util.Set.of("arm64e", "x64")), "foreign snapshot");
    require(p.getRegister("PP").equals(p.getRegister("x27"))
        && p.getRegister("THR").equals(p.getRegister("x26"))
        && p.getRegister("ARGS").equals(p.getRegister("x4"))
        && p.getRegister("GDT").equals(p.getRegister("x21")), "Dart register aliases");
    var nativeLanguage = getLanguage(new LanguageID("AARCH64:LE:64:v8A"));
    var nativeProgram = new ProgramDB("native", nativeLanguage, nativeLanguage.getDefaultCompilerSpec(), this);
    try {
      require(!DartTarget.supports(nativeProgram), "native ARM64 must not enable Dart analysis");
    } finally {
      nativeProgram.release(this);
    }
  }

  public void run() throws Exception {
    var language = getLanguage(new LanguageID("AARCH64:LE:64:dart"));
    p = new ProgramDB(
        "Dart task flow", language, language.getCompilerSpecByID(new CompilerSpecID("dart")), this);
    int tx = p.startTransaction("Task fixtures");
    try {
      p.getMemory()
          .createInitializedBlock("code", a(0x1000), 0x5000, (byte) 0, monitor, false)
          .setExecute(true);
      require(!ghidart.analysis.DartStartupAnalyzer.hasResults(p), "unexpected initial facts");
      verifyTarget();
      verifyFallback();
      verifySuspendCalls();
      verifyLeafCalls();
      verifyBooleansAndOperators();
      verifyThrowExit();
      verifyTails();
      verifyPair();
      var target = fn(0x1800, "real_target", "mov x0,x1", "ret");
      target.setReturn(ghidra.program.model.data.Undefined8DataType.dataType,
          new ghidra.program.model.listing.VariableStorage(p, p.getRegister("x0")),
          SourceType.USER_DEFINED);
      var caller = fn(0x1000, "dispatch_caller", "stp x29,x30,[x15,#-16]!", "mov x29,x15",
          "sub x16,x21,#7,LSL #12", "sub x16,x16,#0xcc0", "ldr x16,[x16]", "blr x16",
          "ldp x29,x30,[x15],#16", "ret");
      var read = fn(0x1100, "read_field", "ldr x9,[x26,#0x78]", "ldr x0,[x9,#0x2018]", "ret");
      var write = fn(
          0x1200, "write_field", "ldr x9,[x26,#0x78]", "str x1,[x9,#0x2018]", "mov x0,x22", "ret");
      var wrong =
          fn(0x1300, "different_pointer", "ldr x9,[x26,#0x80]", "ldr x0,[x9,#0x2018]", "ret");
      var dynamic = fn(0x1400, "unknown_index", "ldr x16,[x21,x2,LSL #3]", "blr x16", "ret");
      var clobber = fn(0x1500, "overwritten_gdt", "mov x21,x1", "ldr x16,[x21]", "blr x16", "ret");
      var handler = fn(0x1600, "with_handler", "ret", "mov x0,x22", "ret");
      p.getSymbolTable().createLabel(a(0x1604), "entry_exception_p1", handler, SourceType.ANALYSIS);
      var indirect = fn(0x1700, "unresolved_jump", "br x3");
      var typeTest = fn(0x1a00, "type_test", "ret");
      typeTest.setCallingConvention("__dart_type_test");
      typeTest.setReturnType(ghidra.program.model.data.VoidDataType.dataType, SourceType.ANALYSIS);
      var acrossTest = fn(0x1b00, "write_after_type_test", "stp x29,x30,[x15,#-16]!", "mov x29,x15",
          "cbz x1,0x1b10", "bl 0x1a00", "ldr x9,[x26,#0x78]", "str x1,[x9,#0x2018]",
          "ldp x29,x30,[x15],#16", "ret");
      var nativeCall = fn(0x1d00, "native_call", "ret");
      nativeCall.setCallingConvention("__dart_native_entry");
      nativeCall.setReturnType(
          ghidra.program.model.data.VoidDataType.dataType, SourceType.ANALYSIS);
      var dispatchAfterTest = fn(0x1e00, "dispatch_after_type_test", "stp x29,x30,[x15,#-16]!",
          "mov x29,x15", "cbz x1,0x1e10", "bl 0x1a00", "sub x16,x21,#7,LSL #12",
          "sub x16,x16,#0xcc0", "ldr x16,[x16]", "blr x16", "ldp x29,x30,[x15],#16", "ret");
      var acrossUnknown = fn(0x1c00, "write_after_unknown_call", "stp x29,x30,[x15,#-16]!",
          "mov x29,x15", "bl 0x1d00", "ldr x9,[x26,#0x78]", "str x1,[x9,#0x2018]",
          "ldp x29,x30,[x15],#16", "ret");

      Address root = p.getAddressFactory().getAddressSpace("OTHER").getAddress(0x200000000L);
      var block = p.getMemory().createInitializedBlock(
          "DartObjects_isolate", root, 0x800, (byte) 0, monitor, false);
      block.setArtificial(true);
      var facts = p.getUsrPropertyManager().createStringPropertyMap("ghidart.L2.objects.v1");
      verifyRc7Regressions(root, facts);
      verifyTryCatchRecovery();
      verifyRc8Regressions(root, facts);
      facts.add(root,
          "{\"kind\":\"DispatchCodeIndex\",\"name\":\"dispatch[104]\",\"value\":1,\"target\":"
          + "\"00001800\"}");
      var pool = p.getMemory().createUninitializedBlock("DartSlots_PP", a(0x6000), 16, true);
      var slotAddress = pool.getStart();
      var exported = p.getUsrPropertyManager().createStringPropertyMap(B4aFacts.POOL_FACTS);
      exported.add(slotAddress, "{\"stable\":true,\"string\":\"hello\"}");
      require("hello".equals(DartConstantPool.evidence(p, slotAddress).value()), "stable literal");
      for (String text : java.util.List.of("a\\u0000b", "\\ud800")) {
        exported.add(slotAddress, "{\"stable\":true,\"string\":\"" + text + "\"}");
        require(!DartConstantPool.evidence(p, slotAddress).liftable(), "lossy native literal");
      }
      var index = DartProgramFacts.Index.read(p, monitor);
      require(a(0x1800).equals(index.dispatchTarget(a(0x1000), 104)), "dispatch origin/index");
      require(DartProgramFacts.find(p, "DispatchCodeIndex", "dispatch[104]", monitor).size() == 1,
          "public query");
      facts.add(root,
          "{\"kind\":\"DispatchCodeIndex\",\"index\":104,\"name\":\"translated "
          + "display\",\"target\":\"00001800\"}");
      require(
          a(0x1800).equals(DartProgramFacts.Index.read(p, monitor).dispatchTarget(a(0x1000), 104)),
          "numeric slot must win");
      require(DartProgramFacts.functionIssues(p, handler)
                  .stream()
                  .anyMatch(s -> s.contains("Exception entry")),
          "hidden catch warning");
      require(ghidart.analysis.DartAnalysisTasks.analysisStatus(p, handler.getEntryPoint())
                  .stream()
                  .anyMatch(line -> line.contains("Exception entry")),
          "missing exception diagnostic");
      require(DartProgramFacts.functionIssues(p, indirect)
                  .stream()
                  .anyMatch(s -> s.contains("Unresolved indirect jump")),
          "unknown flow warning");
      require(DartProgramFacts.functionIssues(p, caller).stream().anyMatch(
                  s -> s.contains("ABI not prepared")),
          "unprepared ABI warning");
      var selected = new AddressSet();
      for (var f : new Function[] {caller, read, write, wrong, dynamic, clobber, acrossTest,
               acrossUnknown, dispatchAfterTest})
        selected.add(f.getEntryPoint());
      runValues(selected);
      require(hasRef(0x1014, a(0x1800), RefType.CALL_OVERRIDE_UNCONDITIONAL),
          "unique GDT target not devirtualized");
      require(hasRef(0x1e1c, a(0x1800), RefType.CALL_OVERRIDE_UNCONDITIONAL),
          "type-test call lost preserved GDT across branch");
      require(!hasRef(0x1404, a(0x1800), RefType.COMPUTED_CALL)
          && !hasRef(0x1404, a(0x1800), RefType.CALL_OVERRIDE_UNCONDITIONAL),
          "invented variable-index target");
      require(!hasRef(0x1508, a(0x1800), RefType.COMPUTED_CALL)
          && !hasRef(0x1508, a(0x1800), RefType.CALL_OVERRIDE_UNCONDITIONAL),
          "ignored overwritten GDT");
      var decompiler = new ghidra.app.decompiler.DecompInterface();
      try {
        require(decompiler.openProgram(p), decompiler.getLastMessage());
        var direct = decompiler.decompileFunction(caller, 20, monitor);
        require(direct.decompileCompleted() && direct.getDecompiledFunction().getC().contains("real_target("),
            "devirtualized GDT call did not render direct call: "
                + (direct.decompileCompleted() ? direct.getDecompiledFunction().getC() : direct.getErrorMessage()));
        var dyn = decompiler.decompileFunction(dynamic, 20, monitor);
        require(dyn.decompileCompleted() && dyn.getDecompiledFunction().getC().contains("GDT["),
            "ARM64 GDT register was not typed as dispatch table: "
                + (dyn.decompileCompleted() ? dyn.getDecompiledFunction().getC() : dyn.getErrorMessage()));
      } finally {
        decompiler.dispose();
      }
      var table = p.getMemory().getBlock("DartSlots_THR_78");
      require(table != null, "no indirect THR model");
      Address slot = table.getStart().add(0x2018);
      require(hasRef(0x1104, slot, RefType.READ), "missing field read");
      require(hasRef(0x1204, slot, RefType.WRITE), "missing field write");
      require(
          hasRef(0x1b14, slot, RefType.WRITE), "type-test call lost preserved THR across branch");
      require(!hasRef(0x1c10, slot, RefType.WRITE), "arbitrary call treated as preserving THR");
      require(!hasRef(0x1304, slot, RefType.READ), "different THR pointers merged");
      require(
          DartProgramFacts.relations(p, slot).stream().anyMatch(r -> r.target().equals(a(0x1104))),
          "query omits field readers");
      require(
          DartProgramFacts.relations(p, slot).stream().anyMatch(r -> r.target().equals(a(0x1204))),
          "query omits field writers");
      var reads =
          DartProgramFacts.relations(p, slot, DartProgramFacts.RelationKind.READ, false, 0, 100);
      var writes =
          DartProgramFacts.relations(p, slot, DartProgramFacts.RelationKind.WRITE, false, 0, 100);
      require(reads.rows().stream().anyMatch(r -> r.target().equals(a(0x1104))), "typed read");
      require(writes.rows().stream().anyMatch(r -> r.target().equals(a(0x1204))), "typed write");
      var cancelled = new ghidra.util.task.TaskMonitorAdapter(true);
      cancelled.cancel();
      try {
        new DartValueAnalyzer().added(p, selected, cancelled, new MessageLog());
        throw new AssertionError("ignored cancellation");
      } catch (ghidra.util.exception.CancelledException expected) {
        require(hasRef(0x1104, slot, RefType.READ), "early cancellation lost existing facts");
      }
      DartValueAnalyzer.invalidate(p, read);
      require(!hasRef(0x1104, slot, RefType.READ), "owned link leaked");
      require(hasRef(0x1204, slot, RefType.WRITE), "unrelated link removed");
      runValues(new AddressSet(read.getEntryPoint()));
      require(hasRef(0x1104, slot, RefType.READ), "rerun failed");
      long refs = p.getReferenceManager().getReferenceCountTo(slot);
      runValues(selected);
      require(p.getReferenceManager().getReferenceCountTo(slot) == refs,
          "duplicate field references on rerun");
      Address second = root.add(0x100000000L);
      p.getMemory()
          .createInitializedBlock("DartObjects_deferred", second, 0x100, (byte) 0, monitor, false)
          .setArtificial(true);
      facts.add(second, "{\"kind\":\"Code\"}");
      DartObjectGraph.link(p, second, a(0x1000), RefType.DATA);
      require(DartProgramFacts.Index.read(p, monitor).dispatchTarget(a(0x1000), 104) == null,
          "borrowed a different scope's table when local table is absent");
      facts.add(second.add(8),
          "{\"kind\":\"DispatchCodeIndex\",\"name\":\"dispatch[104]\",\"target\":\"00001600\"}");
      require(
          a(0x1600).equals(DartProgramFacts.Index.read(p, monitor).dispatchTarget(a(0x1000), 104)),
          "local scope table not selected");
      facts.add(root.add(8), "{\"kind\":\"Code\"}");
      DartObjectGraph.link(p, root.add(8), a(0x1000), RefType.DATA);
      require(DartProgramFacts.Index.read(p, monitor).dispatchTarget(a(0x1000), 104) == null,
          "ambiguous scopes accepted");
      DartObjectGraph.unlink(p, root.add(8), a(0x1000), RefType.DATA);
      DartObjectGraph.unlink(p, second, a(0x1000), RefType.DATA);
      facts.remove(second);
      facts.remove(second.add(8));
      facts.remove(root.add(8));
      facts.remove(root);
      runValues(new AddressSet(caller.getEntryPoint()));
      require(!hasRef(0x1014, a(0x1800), RefType.COMPUTED_CALL)
          && !hasRef(0x1014, a(0x1800), RefType.CALL_OVERRIDE_UNCONDITIONAL),
          "stale GDT reference survived evidence removal");
      require(target.getReturn().getVariableStorage().equals(
                  new ghidra.program.model.listing.VariableStorage(p, p.getRegister("x0"))),
          "user return changed");
      verifyArguments(root);
      verifyClosure(root);
      verifyStackDispatch();
      verifyTailIndirectReturns(root);
      verifyUnresolvedRegisterDispatch();
      println("DART_TASK_FLOW_PASS: dispatch, unknown/clobbered rejection, field readers/writers, "
              + "query, warnings, rerun/revocation");
    } finally {
      p.endTransaction(tx, false);
      p.release(this);
    }
  }

  private void verifyStackDispatch() throws Exception {
    // Separate stores straddle CID extraction. Overwriting the receiver
    // between the header read and the spill must invalidate this inference.
    String[] indices = {"add x7,x3,#15", "sub x7,x3,#1,LSL #12", "mov x7,x3"};
    for (int i = 0; i < 8; i++) {
      long entry = 0x3600 + 0x40 * i;
      var caller = i >= 2 ? fn(entry, "split_" + i, "str x5,[x15]", "ldur x3,[x2,#-1]",
          i % 2 == 1 ? "mov x2,x9" : "mov x8,x9", "ubfx x3,x3,#16,#16", "str x2,[x15,#8]",
          indices[(i - 2) / 2], "ldr x7,[x21,x7,LSL #3]", "blr x7",
          "tbz w0,#4,0x" + Long.toHexString(entry + 40), "nop", "ret")
          : fn(entry, "pair_" + i, "ldur x3,[x2,#-1]", "ubfx x3,x3,#12,#20",
          i == 0 ? "stp x5,x2,[x15]" : "stp x5,x6,[x15]", "add x7,x3,#15",
          "ldr x7,[x21,x7,LSL #3]", "blr x7", "tbz w0,#4,0x" + Long.toHexString(entry + 32),
          "nop", "ret");
      p.getOptions("ghidart.L2").setInt("isolate.cidBits", i >= 2 ? 16 : 20);
      var log = new MessageLog();
      require(new ghidart.analysis.DartAbiAnalyzer().added(p,
          new AddressSet(caller.getEntryPoint()), monitor, log), log.toString());
      int found = 0;
      for (var symbol : p.getSymbolTable().getSymbols(a(entry + (i >= 2 ? 28 : 20)))) {
        var override = ghidra.program.model.pcode.HighFunctionDBUtil.readOverride(symbol);
        if (override == null) continue;
        var sig = (ghidra.program.model.listing.FunctionSignature) override.getDataType();
        require("__dart_stack_args".equals(sig.getCallingConventionName()), "unexpected convention");
        found++;
      }
      require(found == 1 - i % 2, "dispatch receiver must match the class ID source in case " + i);
    }

    // 1-word stack GDT call with a 32-bit mov+movk selector offset (e.g. get:length).
    p.getOptions("ghidart.L2").setInt("isolate.cidBits", 20);
    var oneWord = fn(0x4000, "stack_one_movk",
        "ldur x0,[x1,#-1]", "ubfx x0,x0,#12,#20", "str x1,[x15]",
        "mov x17,#0xa97", "movk x17,#1,LSL #16", "add x30,x0,x17",
        "ldr x30,[x21,x30,LSL #3]", "blr x30", "ret");
    // 2-word stack GDT call with xzr and no post-call boolean test (e.g. tail ==).
    var twoWordXzr = fn(0x4040, "stack_two_xzr",
        "ldur x0,[x2,#-1]", "ubfx x0,x0,#12,#20", "stp xzr,x2,[x15]",
        "mov x30,x0", "ldr x30,[x21,x30,LSL #3]", "blr x30", "ret");
    // Smi-guarded 2-word stack GDT call (mov x0,#0x3c; tbz w3,#0,join; ...).
    var smiGuard = fn(0x4080, "stack_smi_guard",
        "mov x0,#0x3c", "tbz w3,#0,0x4090", "ldur x0,[x3,#-1]", "ubfx x0,x0,#12,#20",
        "stp xzr,x3,[x15]", "mov x30,x0", "ldr x30,[x21,x30,LSL #3]", "blr x30", "ret");
    var log = new MessageLog();
    var extra = new AddressSet();
    extra.add(oneWord.getEntryPoint());
    extra.add(twoWordXzr.getEntryPoint());
    extra.add(smiGuard.getEntryPoint());
    require(new ghidart.analysis.DartAbiAnalyzer().added(p, extra, monitor, log), log.toString());
    require(overrideParamCount(0x401c, "__dart_stack_args") == 1, "expected 1-word mov+movk stack GDT");
    require(overrideParamCount(0x4054, "__dart_stack_args") == 2, "expected 2-word xzr stack GDT");
    require(overrideParamCount(0x409c, "__dart_stack_args") == 2, "expected 2-word Smi-guarded stack GDT");
  }

  private void verifyTailIndirectReturns(Address root) throws Exception {
    var word = ghidart.target.DartTarget.wordResult(p);
    // 1. Direct caller reads x0 after indirect tail-returning callee -> word return.
    var indUsed = fn(0x4200, "ind_tail_used",
        "stp x29,x30,[x15,#-16]!", "mov x29,x15", "blr x30",
        "mov x15,x29", "ldp x29,x30,[x15],#16", "ret");
    fn(0x4240, "ind_tail_used_caller",
        "stp x29,x30,[x15,#-16]!", "mov x29,x15", "bl 0x4200", "mov x2,x0",
        "mov x15,x29", "ldp x29,x30,[x15],#16", "ret");
    // 2. Tail-forwarding chain (ind_chain_top -> ind_chain_mid -> ind_chain_leaf).
    var indLeaf = fn(0x4280, "ind_chain_leaf",
        "stp x29,x30,[x15,#-16]!", "mov x29,x15", "blr x30",
        "mov x15,x29", "ldp x29,x30,[x15],#16", "ret");
    fn(0x42c0, "ind_chain_mid",
        "stp x29,x30,[x15,#-16]!", "mov x29,x15", "bl 0x4280",
        "mov x15,x29", "ldp x29,x30,[x15],#16", "ret");
    fn(0x4300, "ind_chain_top",
        "stp x29,x30,[x15,#-16]!", "mov x29,x15", "bl 0x42c0", "str x0,[x15]",
        "mov x15,x29", "ldp x29,x30,[x15],#16", "ret");
    // 3. Counterexample: direct caller overwrites x0 without reading -> stays void.
    var indDiscard = fn(0x4340, "ind_tail_discard",
        "stp x29,x30,[x15,#-16]!", "mov x29,x15", "blr x30",
        "mov x15,x29", "ldp x29,x30,[x15],#16", "ret");
    fn(0x4380, "ind_tail_discard_caller",
        "stp x29,x30,[x15,#-16]!", "mov x29,x15", "bl 0x4340", "mov x0,xzr",
        "mov x15,x29", "ldp x29,x30,[x15],#16", "ret");
    // 4. Closures with zero direct callers: non-void FunctionType vs void_type.
    var closureBool = fn(0x43c0, "ind_closure_bool",
        "stp x29,x30,[x15,#-16]!", "mov x29,x15", "blr x30",
        "mov x15,x29", "ldp x29,x30,[x15],#16", "ret");
    var closureVoid = fn(0x4400, "ind_closure_void",
        "stp x29,x30,[x15,#-16]!", "mov x29,x15", "blr x30",
        "mov x15,x29", "ldp x29,x30,[x15],#16", "ret");
    var facts = p.getUsrPropertyManager().getStringPropertyMap(DartObjectGraph.FACTS);
    // Synthetic Function -> FunctionType -> Type (bool) / void_type in DartObjects_isolate.
    facts.add(root.add(20 * 8), "{\"type\":{\"refId\":20,\"cid\":49}}");
    facts.add(root.add(21 * 8), "{\"baseRole\":\"void_type\"}");
    facts.add(root.add(22 * 8), "{\"signature\":{\"refId\":22,\"numFixed\":1,\"numOptional\":0,\"hasImplicit\":true,\"resultTypeRefId\":20}}");
    facts.add(root.add(23 * 8), "{\"signature\":{\"refId\":23,\"numFixed\":0,\"numOptional\":0,\"hasImplicit\":true,\"resultTypeRefId\":21}}");
    facts.add(root.add(24 * 8), "{\"kind\":\"Function\",\"functionInfo\":{\"refId\":24,\"ownerRefId\":0,\"hasThis\":false,\"signatureRefId\":22,\"role\":\"ClosureFunction\"}}");
    facts.add(root.add(25 * 8), "{\"kind\":\"Function\",\"functionInfo\":{\"refId\":25,\"ownerRefId\":0,\"hasThis\":false,\"signatureRefId\":23,\"role\":\"ClosureFunction\"}}");
    DartObjectGraph.link(p, root.add(24 * 8), closureBool.getEntryPoint(), RefType.DATA);
    DartObjectGraph.link(p, root.add(25 * 8), closureVoid.getEntryPoint(), RefType.DATA);

    var set = new AddressSet();
    set.add(indUsed.getEntryPoint());
    set.add(indLeaf.getEntryPoint());
    set.add(indDiscard.getEntryPoint());
    set.add(closureBool.getEntryPoint());
    set.add(closureVoid.getEntryPoint());
    var log = new MessageLog();
    require(new ghidart.analysis.DartAbiAnalyzer().added(p, set, monitor, log), log.toString());
    require(indUsed.getReturn().getVariableStorage().equals(word),
        "caller-consumed indirect tail lost word: " + indUsed.getReturn().getVariableStorage());
    require(indLeaf.getReturn().getVariableStorage().equals(word),
        "tail-chained indirect leaf lost word: " + indLeaf.getReturn().getVariableStorage());
    require(indDiscard.getReturn().getVariableStorage().isVoidStorage()
        || indDiscard.getReturn().getVariableStorage().isUnassignedStorage(),
        "discarded indirect tail must stay void: " + indDiscard.getReturn().getVariableStorage());
    require(closureBool.getReturn().getVariableStorage().equals(word),
        "non-void closure lost word: " + closureBool.getReturn().getVariableStorage());
    require(closureVoid.getReturn().getVariableStorage().isVoidStorage()
        || closureVoid.getReturn().getVariableStorage().isUnassignedStorage(),
        "void closure must stay void: " + closureVoid.getReturn().getVariableStorage());
  }

  private void verifyUnresolvedRegisterDispatch() throws Exception {
    p.getOptions("ghidart.L2").setInt("isolate.cidBits", 20);
    // 1. Receiver-only register GDT call where [x1, #-1] consumes x1.
    var recvOnly = fn(0x4500, "unres_recv_only",
        "stp x29,x30,[x15,#-16]!", "mov x29,x15",
        "ldur x0,[x1,#-1]", "ubfx x0,x0,#12,#20",
        "add x30,x0,#0x10", "ldr x30,[x21,x30,LSL #3]", "blr x30",
        "ldp x29,x30,[x15],#16", "ret");
    // 2. Receiver + arg1 (x2) with a dead post-gap register (x5 while x3 is absent).
    var twoGap = fn(0x4540, "unres_two_with_gap",
        "stp x29,x30,[x15,#-16]!", "mov x29,x15",
        "mov x5,#0x2a", "mov x2,#7",
        "ldur x0,[x1,#-1]", "ubfx x0,x0,#12,#20",
        "add x30,x0,#0x10", "ldr x30,[x21,x30,LSL #3]", "blr x30",
        "ldp x29,x30,[x15],#16", "ret");
    // 3. Unresolved register GDT call whose double return (d0) is consumed.
    var fpRet = fn(0x4580, "unres_double_ret",
        "stp x29,x30,[x15,#-16]!", "mov x29,x15",
        "ldur x0,[x1,#-1]", "ubfx x0,x0,#12,#20",
        "add x30,x0,#0x10", "ldr x30,[x21,x30,LSL #3]", "blr x30",
        "fadd d0,d0,d0", "ldp x29,x30,[x15],#16", "ret");
    // 4. Counterexample: receiver x1 is overwritten before blr -> must NOT install override.
    var clobbered = fn(0x45c0, "unres_clobbered_recv",
        "stp x29,x30,[x15,#-16]!", "mov x29,x15",
        "ldur x0,[x1,#-1]", "ubfx x0,x0,#12,#20",
        "mov x1,#1",
        "add x30,x0,#0x10", "ldr x30,[x21,x30,LSL #3]", "blr x30",
        "ldp x29,x30,[x15],#16", "ret");
    var selected = new AddressSet();
    for (var f : java.util.List.of(recvOnly, twoGap, fpRet, clobbered)) {
      selected.add(f.getEntryPoint());
    }
    var log = new MessageLog();
    var valueAnalyzer = new DartValueAnalyzer();
    require(valueAnalyzer.analyzeFunctions(p, selected, monitor, log), log.toString());
    require(overrideParamCount(0x4518, "__dart") == 1,
        "expected receiver-only override at 0x4518, got " + overrideParamCount(0x4518, "__dart"));
    require(overrideParamCount(0x4560, "__dart") == 2,
        "expected 2-arg override (dropping post-gap x5) at 0x4560, got "
            + overrideParamCount(0x4560, "__dart"));
    require(overrideParamCount(0x4598, "__dart") == 1,
        "expected 1-arg double-return override at 0x4598, got "
            + overrideParamCount(0x4598, "__dart"));
    require(overrideParamCount(0x45dc, "__dart") == -1,
        "clobbered receiver must not receive unresolved GDT override");
    boolean sawDouble = false;
    for (var symbol : p.getSymbolTable().getSymbols(a(0x4598))) {
      var override = ghidra.program.model.pcode.HighFunctionDBUtil.readOverride(symbol);
      if (override != null && ((ghidra.program.model.listing.FunctionSignature) override.getDataType())
          .getReturnType() instanceof ghidra.program.model.data.DoubleDataType) sawDouble = true;
    }
    require(sawDouble, "double-consuming unresolved GDT call did not get double return type");
    // Repeat idempotency + USER_DEFINED override preservation.
    require(valueAnalyzer.analyzeFunctions(p, selected, monitor, log), log.toString());
    require(overrideParamCount(0x4518, "__dart") == 1, "rerun lost receiver-only override");
    var manual = new ghidra.program.model.data.FunctionDefinitionDataType(
        "manual_dispatch", p.getDataTypeManager());
    manual.setReturnType(ghidra.program.model.data.IntegerDataType.dataType);
    ghidra.program.model.pcode.HighFunctionDBUtil.writeOverride(recvOnly, a(0x4518), manual);
    require(valueAnalyzer.analyzeFunctions(p, new AddressSet(recvOnly.getEntryPoint()), monitor, log),
        log.toString());
    boolean keptManual = false;
    for (var symbol : p.getSymbolTable().getSymbols(a(0x4518))) {
      var override = ghidra.program.model.pcode.HighFunctionDBUtil.readOverride(symbol);
      if (override == null) continue;
      var sig = (ghidra.program.model.listing.FunctionSignature) override.getDataType();
      if (sig.getArguments().length == 0 && sig.getReturnType().getLength() == 4) keptManual = true;
    }
    require(keptManual, "USER_DEFINED call override was overwritten during rerun");
  }

  private int overrideParamCount(long site, String expectedConvention) {
    for (var symbol : p.getSymbolTable().getSymbols(a(site))) {
      var override = ghidra.program.model.pcode.HighFunctionDBUtil.readOverride(symbol);
      if (override == null) continue;
      var sig = (ghidra.program.model.listing.FunctionSignature) override.getDataType();
      require(expectedConvention.equals(sig.getCallingConventionName()), "unexpected convention: " + sig);
      return sig.getArguments().length;
    }
    return -1;
  }

  private void verifyArguments(Address root) throws Exception {
    var facts = p.getUsrPropertyManager().getStringPropertyMap(DartObjectGraph.FACTS);
    p.getOptions("ghidart.L2").setString("ghidart.L2.isolate.cids", "{\"immutableArray\":42}");
    var slot = root.add(16);
    var list = root.add(24);
    facts.add(slot, "{\"poolRef\":1,\"index\":0,\"kind\":\"TAGGED\",\"refId\":3,"
        + "\"bits\":17,\"stableTaggedBits\":17,\"patchable\":false}");
    // Array type, type args len, count, size, positional, name, position, sentinel.
    facts.add(list, "{\"serialized\":{\"cid\":42,\"references\":[4,5,6,7,7,8,7,4]}}");
    facts.add(root.add(32), "{\"baseRole\":\"null\"}");
    facts.add(root.add(40), "{\"integer\":0}");
    facts.add(root.add(48), "{\"integer\":2}");
    facts.add(root.add(56), "{\"integer\":1}");
    var key = root.add(64);
    DartObjectGraph.link(p, slot, list, RefType.DATA);
    var target = fn(0x3500, "descriptor_target", "mov x9,x1", "bl 0x3800", "ret");
    var caller = fn(0x3580, "named_call", "str x2,[x15]", "mov x1,x3", "ldr x4,[x27,#16]",
        "bl 0x3500", "mov x1,x0", "ret");
    DartObjectGraph.link(p, a(0x3588), slot, RefType.READ);
    var abi = new ghidart.analysis.DartAbiAnalyzer();
    var log = new MessageLog();
    var selection = new AddressSet(caller.getEntryPoint());
    // x1 is written at the call site but the callee consumes only d0.
    fn(0x3800, "floating_target", "fmov d1,d0", "ret");
    var floating = fn(0x3880, "floating", "str x2,[x15]", "mov x1,x3", "ldr x4,[x27,#16]",
        "bl 0x3800", "ret");
    var pass = fn(0x3900, "pass_through", "str x2,[x15]", "ldr x4,[x27,#16]", "bl 0x3500", "mov x1,x0", "ret");
    DartObjectGraph.link(p, a(0x3888), slot, RefType.READ);
    DartObjectGraph.link(p, a(0x3904), slot, RefType.READ);
    selection.add(floating.getEntryPoint());
    selection.add(pass.getEntryPoint());
    // Simulate a previous Parameter ID pass joining two volatile outputs.
    // A caller-only rerun must not rewrite this unselected signature.
    var pair = ghidra.program.model.data.Undefined.getUndefinedDataType(16);
    var pairStorage = p.getCompilerSpec().getCallingConvention("__dart_pair").getStorageLocations(
        p, new ghidra.program.model.data.DataType[] {pair}, true, false)[0];
    for (long site : new long[] {0x358c, 0x3908}) {
      p.getReferenceManager().addMemoryReference(a(site), target.getEntryPoint(),
          RefType.UNCONDITIONAL_CALL, SourceType.ANALYSIS, 0);
    }
    target.setCustomVariableStorage(true);
    target.setReturn(pair, pairStorage, SourceType.ANALYSIS);
    target.setSignatureSource(SourceType.ANALYSIS);
    for (var name : java.util.List.of("first", "second", "second", "")) {
      facts.add(key, "{\"inheritedString\":{\"value\":\"" + name + "\"}}");
      require(abi.added(p, selection, monitor, log), log.toString());
      int found = 0;
      for (var symbol : p.getSymbolTable().getSymbols(a(0x358c))) {
        var saved = ghidra.program.model.pcode.HighFunctionDBUtil.readOverride(symbol);
        if (saved == null) continue;
        var signature = (ghidra.program.model.listing.FunctionSignature) saved.getDataType();
        var args = signature.getArguments();
        require(args.length == 3 && args[2].getName().equals(name), "stale named input " + signature);
        found++;
      }
      require(target.getReturn().getVariableStorage().isCompoundStorage(), "changed unselected target");
      require(!hasSignature(0x388c), "scratch x1 confused with floating input");
      require(hasSignature(0x3908) == !name.isEmpty(), "lost pass-through x1");
      // Without the descriptor the native analyzer sees the old joined
      // callee and the caller discarding its high word (mov x1,x0).
      if (name.isEmpty()) {
        require(!caller.getReturn().getVariableStorage().isCompoundStorage(),
            "discarded high word leaked into the caller");
      } else {
        require(!caller.getReturn().getVariableStorage().equals(DartTarget.wordResult(p)),
            "an input descriptor cannot prove a forwarded return value");
      }
      require(found == (name.isEmpty() ? 0 : 1), "wrong descriptor override count " + found + log);
    }
    // A locally assembled Record can have a caller that ignores one component.
    facts.add(key, "{\"inheritedString\":{\"value\":\"unit\"}}");
    var record = fn(0x3a00, "record", "mov x0,x1", "mov x1,x2", "ret");
    record.setCustomVariableStorage(true);
    record.setReturn(pair, pairStorage, SourceType.ANALYSIS);
    var first = fn(0x3a80, "first_field", "str x2,[x15]", "ldr x4,[x27,#16]",
        "bl 0x3a00", "mov x1,x0", "ret");
    record.setSignatureSource(SourceType.ANALYSIS);
    p.getReferenceManager().addMemoryReference(a(0x3a88), record.getEntryPoint(),
        RefType.UNCONDITIONAL_CALL, SourceType.ANALYSIS, 0);
    DartObjectGraph.link(p, a(0x3a84), slot, RefType.READ);
    require(abi.added(p, new AddressSet(first.getEntryPoint()), monitor, log), log.toString());
    require(!hasSignature(0x3a88), "overrode a real pair with a word");

    // Direct descriptor call storing xzr (zero) onto the outgoing stack, plus
    // register+descriptor GDT dispatch (2 regs + 1 stack) and its FPU-write counterexample.
    var xzrTarget = fn(0x40c0, "xzr_target", "mov x0,x1", "ret");
    var xzrCall = fn(0x4100, "xzr_stack_call",
        "str xzr,[x15]", "mov x1,x3", "ldr x4,[x27,#16]", "bl 0x40c0", "ret");
    p.getReferenceManager().addMemoryReference(a(0x410c), xzrTarget.getEntryPoint(),
        RefType.UNCONDITIONAL_CALL, SourceType.ANALYSIS, 0);
    DartObjectGraph.link(p, a(0x4108), slot, RefType.READ);
    // Descriptor for 2 register args + 1 stack arg: [types=0, count=3, size=1, pos=3, null].
    var slot2 = root.add(72);
    var list2 = root.add(80);
    facts.add(slot2, "{\"poolRef\":1,\"index\":1,\"kind\":\"TAGGED\",\"refId\":10,"
        + "\"bits\":17,\"stableTaggedBits\":17,\"patchable\":false}");
    facts.add(root.add(88), "{\"integer\":3}");
    facts.add(list2, "{\"serialized\":{\"cid\":42,\"references\":[4,5,11,7,11,4]}}");
    DartObjectGraph.link(p, slot2, list2, RefType.DATA);
    p.getOptions("ghidart.L2").setInt("isolate.cidBits", 20);
    var regGdt = fn(0x4140, "reg_desc_gdt",
        "ldur x0,[x1,#-1]", "ubfx x0,x0,#12,#20", "mov x2,#0", "str x5,[x15]", "ldr x4,[x27,#24]",
        "add x30,x0,#15", "ldr x30,[x21,x30,LSL #3]", "blr x30", "ret");
    var regGdtFloat = fn(0x4180, "reg_desc_gdt_fp",
        "ldur x0,[x1,#-1]", "ubfx x0,x0,#12,#20", "mov x2,#0", "fmov d0,d1", "str x5,[x15]", "ldr x4,[x27,#24]",
        "add x30,x0,#15", "ldr x30,[x21,x30,LSL #3]", "blr x30", "ret");
    DartObjectGraph.link(p, a(0x4150), slot2, RefType.READ);
    DartObjectGraph.link(p, a(0x4194), slot2, RefType.READ);
    var set = new AddressSet(xzrTarget.getEntryPoint());
    set.add(xzrCall.getEntryPoint());
    set.add(regGdt.getEntryPoint());
    set.add(regGdtFloat.getEntryPoint());
    require(abi.added(p, set, monitor, log), log.toString());
    require(overrideParamCount(0x410c, "__dart_args_1") == 3, "xzr stack store lost descriptor layout");
    require(overrideParamCount(0x415c, "__dart_args_2") == 4, "register+descriptor GDT layout missing");
    require(!hasSignature(0x41a0), "FPU write must reject CPU-only register+descriptor GDT layout");
  }

  private void verifyClosure(Address root) throws Exception {
    // Reuse the immutable descriptor fixture with two positional stack words.
    var facts = p.getUsrPropertyManager().getStringPropertyMap(DartObjectGraph.FACTS);
    var list = root.add(24);
    facts.add(list, "{\"serialized\":{\"cid\":42,\"references\":[4,5,6,6,6,4]}}");
    var valid = fn(0x3200, "callback", "stp x1,x2,[x15]", "mov x0,x2", "ldr x4,[x27,#16]",
        "ldur x2,[x0,#55]", "blr x2", "ret");
    var wrong = fn(0x3240, "other_callback", "stp x1,x2,[x15]", "mov x0,x3", "ldr x4,[x27,#16]",
        "ldur x2,[x0,#55]", "blr x2", "ret");
    for (var f : java.util.List.of(valid, wrong))
      DartObjectGraph.link(p, f.getEntryPoint().add(8), root.add(16), RefType.READ);
    var abi = new ghidart.analysis.DartAbiAnalyzer();
    var entries = new AddressSet(valid.getEntryPoint());
    entries.add(wrong.getEntryPoint());
    var log = new MessageLog();
    require(abi.added(p, entries, monitor, log), log.toString());
    require(hasSignature(0x3210) && !hasSignature(0x3250), "closure source mismatch");
    facts.remove(list);
    require(abi.added(p, entries, monitor, log), log.toString());
    require(!hasSignature(0x3210), "closure survived descriptor removal");
  }

  private boolean hasSignature(long site) {
    for (var symbol : p.getSymbolTable().getSymbols(a(site)))
      if (ghidra.program.model.pcode.HighFunctionDBUtil.readOverride(symbol) != null) return true;
    return false;
  }

  private void verifyPair() throws Exception {
    // x1 enters as the first parameter and returns as the second field.
    var target = fn(0x3b00, "swap", "mov x0,x2", "mov x3,x1", "ret");
    fn(0x3b40, "both_fields", "bl 0x3b00", "mov x2,x0", "mov x3,x1", "ret");
    var refs = p.getReferenceManager();
    var ref = refs.addMemoryReference(a(0x3b40), target.getEntryPoint(),
        RefType.UNCONDITIONAL_CALL, SourceType.ANALYSIS, 0);
    var abi = new ghidart.analysis.DartAbiAnalyzer();
    var log = new MessageLog();
    var selected = new AddressSet(target.getEntryPoint());
    for (int pass = 0; pass < 2; pass++) {
      require(abi.added(p, selected, monitor, log), log.toString());
      require(target.getParameterCount() == 2 && target.getReturn().getVariableStorage().isCompoundStorage(),
          "lost forwarded field " + target.getPrototypeString(false, true));
    }
    refs.delete(ref);
    require(abi.added(p, selected, monitor, log), log.toString());
    require(!"__dart_pair".equals(target.getCallingConventionName())
        && !target.getReturn().getVariableStorage().isCompoundStorage(), "stale pair result");

    // Two separate callers can each consume a different word of a
    // MakePairInstr result. Both copies must directly follow the call.
    var single = fn(0x3c00, "pair_single", "mov x0,x1", "mov x3,x1", "mov x1,x2", "ret");
    fn(0x3c40, "pair_low", "bl 0x3c00", "mov x2,x0", "mov x0,x2", "ret");
    fn(0x3c80, "pair_high", "bl 0x3c00", "mov x2,x1", "mov x0,x2", "ret");
    refs.addMemoryReference(a(0x3c40), single.getEntryPoint(),
        RefType.UNCONDITIONAL_CALL, SourceType.ANALYSIS, 0);
    var highRef = refs.addMemoryReference(a(0x3c80), single.getEntryPoint(),
        RefType.UNCONDITIONAL_CALL, SourceType.ANALYSIS, 0);
    var singleSet = new AddressSet(single.getEntryPoint());
    require(abi.added(p, singleSet, monitor, log), log.toString());
    require("__dart_pair".equals(single.getCallingConventionName())
        && single.getParameterCount() == 2
        && single.getReturn().getVariableStorage().isCompoundStorage(),
        "single-field callers did not prove a pair " + single.getPrototypeString(false, true));
    // Removing one caller must revoke the pair: only the low word remains used.
    refs.delete(highRef);
    require(abi.added(p, singleSet, monitor, log), log.toString());
    require(!"__dart_pair".equals(single.getCallingConventionName())
        && !single.getReturn().getVariableStorage().isCompoundStorage(),
        "stale pair after high caller removed: " + single.getPrototypeString(false, true));
    refs.addMemoryReference(a(0x3c80), single.getEntryPoint(),
        RefType.UNCONDITIONAL_CALL, SourceType.ANALYSIS, 0);
    require(abi.added(p, singleSet, monitor, log), log.toString());
    require("__dart_pair".equals(single.getCallingConventionName()), "pair evidence not restored");

    // A caller that overwrites the high word before reading either register
    // cannot prove that the second word is a result.
    var clobbered = fn(0x3d00, "pair_clobbered", "mov x0,x1", "mov x1,x2", "ret");
    fn(0x3d40, "pair_clobbered_low", "bl 0x3d00", "mov x2,x0", "mov x0,x2", "ret");
    fn(0x3d80, "pair_clobbered_high", "bl 0x3d00", "mov x1,x3", "mov x2,x0", "mov x0,x2", "ret");
    refs.addMemoryReference(a(0x3d40), clobbered.getEntryPoint(),
        RefType.UNCONDITIONAL_CALL, SourceType.ANALYSIS, 0);
    refs.addMemoryReference(a(0x3d80), clobbered.getEntryPoint(),
        RefType.UNCONDITIONAL_CALL, SourceType.ANALYSIS, 0);
    require(abi.added(p, new AddressSet(clobbered.getEntryPoint()), monitor, log), log.toString());
    require(!"__dart_pair".equals(clobbered.getCallingConventionName()),
        "clobbered high word treated as pair use");

    // An ordinary scalar result consumed by several callers is not a pair.
    var scalar = fn(0x3e00, "scalar_word", "mov x0,x1", "ret");
    fn(0x3e40, "scalar_one", "bl 0x3e00", "mov x2,x0", "mov x0,x2", "ret");
    fn(0x3e80, "scalar_two", "bl 0x3e00", "mov x2,x0", "mov x0,x2", "ret");
    refs.addMemoryReference(a(0x3e40), scalar.getEntryPoint(),
        RefType.UNCONDITIONAL_CALL, SourceType.ANALYSIS, 0);
    refs.addMemoryReference(a(0x3e80), scalar.getEntryPoint(),
        RefType.UNCONDITIONAL_CALL, SourceType.ANALYSIS, 0);
    require(abi.added(p, new AddressSet(scalar.getEntryPoint()), monitor, log), log.toString());
    require(!"__dart_pair".equals(scalar.getCallingConventionName()), "scalar became a pair");

    // x1 may simply retain the original receiver. Reading it in a
    // different caller cannot turn an identity function into a Record.
    fn(0x3ec0, "scalar_passthrough", "bl 0x3e00", "mov x2,x1", "mov x0,x2", "ret");
    refs.addMemoryReference(a(0x3ec0), scalar.getEntryPoint(),
        RefType.UNCONDITIONAL_CALL, SourceType.ANALYSIS, 0);
    require(abi.added(p, new AddressSet(scalar.getEntryPoint()), monitor, log), log.toString());
    require(!"__dart_pair".equals(scalar.getCallingConventionName())
        && !scalar.getReturn().getVariableStorage().isCompoundStorage(), "receiver became second output");

    // A user-defined return signature is never replaced by a pair contract.
    var pinned = fn(0x3f00, "pinned_pair", "mov x0,x1", "mov x3,x1", "mov x1,x2", "ret");
    fn(0x3f40, "pinned_low", "bl 0x3f00", "mov x2,x0", "mov x0,x2", "ret");
    fn(0x3f80, "pinned_high", "bl 0x3f00", "mov x2,x1", "mov x0,x2", "ret");
    refs.addMemoryReference(a(0x3f40), pinned.getEntryPoint(),
        RefType.UNCONDITIONAL_CALL, SourceType.ANALYSIS, 0);
    refs.addMemoryReference(a(0x3f80), pinned.getEntryPoint(),
        RefType.UNCONDITIONAL_CALL, SourceType.ANALYSIS, 0);
    var wordResult = DartTarget.wordResult(p);
    pinned.setReturn(ghidra.program.model.data.Undefined8DataType.dataType, wordResult,
        SourceType.USER_DEFINED);
    pinned.setSignatureSource(SourceType.USER_DEFINED);
    require(abi.added(p, new AddressSet(pinned.getEntryPoint()), monitor, log), log.toString());
    require(!"__dart_pair".equals(pinned.getCallingConventionName())
        && pinned.getReturn().getVariableStorage().equals(wordResult)
        && pinned.getSignatureSource() == SourceType.USER_DEFINED,
        "user signature replaced by pair contract: " + pinned.getPrototypeString(false, true)
            + " sig=" + pinned.getSignatureSource() + " store="
            + pinned.getReturn().getVariableStorage() + " word=" + wordResult);
  }

  private void verifyTails() throws Exception {
    var target = fn(0x3100, "tail_word", "add x0,x1,#7", "ret");
    var word = ghidra.program.model.data.Undefined8DataType.dataType;
    target.addParameter(new ghidra.program.model.listing.ParameterImpl("value", word, p),
        SourceType.USER_DEFINED);
    target.setReturnType(word, SourceType.USER_DEFINED);
    var direct = fn(0x3140, "direct_tail", "mov x1,x2", "b 0x3100");
    var indirect = fn(0x3180, "unknown_tail", "br x3");
    p.getListing().getInstructionAt(a(0x3180)).setFlowOverride(
        ghidra.program.model.listing.FlowOverride.CALL_RETURN);
    var local = fn(0x31c0, "internal", "b 0x31c8", "nop", "mov x0,x1", "ret");
    var entries = new AddressSet();
    for (var f : java.util.List.of(direct, indirect, local)) entries.add(f.getEntryPoint());
    var log = new MessageLog();
    require(new ghidart.analysis.DartAbiAnalyzer().added(p, entries, monitor, log), log.toString());
    require(!direct.hasNoReturn() && !indirect.hasNoReturn() && !local.hasNoReturn()
        && local.getBody().contains(a(0x31c8)) && !direct.getBody().contains(target.getEntryPoint()),
        "tail transfer changed ownership or implied no-return");
    var dc = new ghidra.app.decompiler.DecompInterface();
    try {
      require(dc.openProgram(p), dc.getLastMessage());
      var code = dc.decompileFunction(direct, 20, monitor).getDecompiledFunction().getC();
      require((code.contains("tail_word(param_1)") || code.contains("return param_1 + 7;"))
          && !code.contains("return;") && direct.getReturn().getVariableStorage().equals(DartTarget.wordResult(p)),
          "Lost ARM64 tail arguments or result: " + code);
    } finally {
      dc.dispose();
    }
  }

  private void verifyThrowExit() throws Exception {
    var fail = fn(0x3400, "throw_error", "brk #0");
    fail.setNoReturn(true);
    var result = fn(0x3440, "make_object", "mov x0,x1", "ret");
    result.setReturnType(ghidra.program.model.data.LongLongDataType.dataType, SourceType.USER_DEFINED);
    var wrapper = fn(0x3480, "forward_or_throw", "stp x29,x30,[x15,#-16]!", "mov x29,x15",
        "cbz x1,0x3498", "bl 0x3440", "ldp x29,x30,[x15],#16", "ret", "bl 0x3400");
    var log = new MessageLog();
    require(new ghidart.analysis.DartAbiAnalyzer().added(p,
        new AddressSet(wrapper.getEntryPoint()), monitor, log), log.toString());
    require(wrapper.getReturn().getVariableStorage().equals(ghidart.target.DartTarget.wordResult(p)),
        "throw exit erased a forwarded result");
  }

  // GenerateAwaitStub and GenerateAwaitWithTypeCheckStub both save the
  // caller frame. Only the latter also takes SuspendStubABI::kTypeArgsReg.
  private void verifySuspendCalls() throws Exception {
    var calls = new AddressSet();
    for (int i = 0; i < 2; i++) {
      long helper = 0x2100 + i * 0x100;
      fn(helper, "suspend_" + i, "ldur x3,[x29,#-8]", "mov x2,x29", "sub x2,x2,x15",
          "stp x29,x30,[x15,#-16]!", "mov x29,x15", i == 0 ? "nop" : "str x1,[x15,#-8]!",
          "ldr x1,[x29]", "stur x3,[x1,#-8]", "nop", "nop", "mov x15,x29",
          "ldp x29,x30,[x15],#16", "mov x15,x29", "ldp x29,x30,[x15],#16", "ret");
      var caller = fn(0x2300 + i * 0x100, "await_" + i, "stp x29,x30,[x15,#-16]!",
          "mov x29,x15", "bl 0x" + Long.toHexString(helper), "ldp x29,x30,[x15],#16", "ret");
      calls.add(caller.getEntryPoint());
    }
    var log = new MessageLog();
    var abi = new ghidart.analysis.DartAbiAnalyzer();
    for (int pass = 0; pass < 2; pass++) {
      require(abi.added(p, calls, monitor, log), log.toString());
      for (int i = 0; i < 2; i++) {
        int found = 0;
        for (var symbol : p.getSymbolTable().getSymbols(a(0x2308 + i * 0x100))) {
          var override = ghidra.program.model.pcode.HighFunctionDBUtil.readOverride(symbol);
          if (override == null) continue;
          var signature = (ghidra.program.model.listing.FunctionSignature) override.getDataType();
          require(signature.getArguments().length == 1 + i, "wrong suspend arity");
          found++;
        }
        require(found == 1, "suspend variant " + i + " has " + found + " contracts: " + log);
      }
    }

    var site = a(0x2308);
    var caller = p.getFunctionManager().getFunctionAt(a(0x2300));
    var manual = new ghidra.program.model.data.FunctionDefinitionDataType(
        "manual", p.getDataTypeManager());
    manual.setReturnType(ghidra.program.model.data.IntegerDataType.dataType);
    ghidra.program.model.pcode.HighFunctionDBUtil.writeOverride(caller, site, manual);
    require(abi.added(p, calls, monitor, log), log.toString());
    int found = 0;
    for (var symbol : p.getSymbolTable().getSymbols(site)) {
      var override = ghidra.program.model.pcode.HighFunctionDBUtil.readOverride(symbol);
      if (override == null) continue;
      var signature = (ghidra.program.model.listing.FunctionSignature) override.getDataType();
      require(signature.getArguments().length == 0 && signature.getReturnType().getLength() == 4,
          "user override replaced during reanalysis");
      found++;
    }
    require(found == 1, "lost manual override");
  }

  // Inline C-leaf transitions (EnterCFrame .. CALL .. LeaveCFrame) must stay
  // affine, preserve FP/LR across addrTied frames, install C-ABI overrides, and
  // prove THR->vm_tag without affecting unrelated stack alignments.
  private void verifyLeafCalls() throws Exception {
    var leafDouble = fn(0x4800, "leaf_double",
        "stp x29,x30,[x15,#-16]!", "mov x29,x15", "sub x15,x15,#16",
        "ldur x3,[x4,#0x17]", "add x3,x29,x3,LSL #2", "ldr x19,[x3,#0x10]",
        "stur x19,[x29,#-8]", "scvtf d0,x1",
        "stp x29,x30,[x15,#-16]!", "mov x29,x15", "and x15,x15,#-16", "mov sp,x15",
        "ldr x16,[x26,#0x730]", "str x16,[x26,#0x6b8]", "blr x16",
        "mov x16,#8", "str x16,[x26,#0x6b8]",
        "ldr x16,[x26,#0x680]", "sub sp,x16,#0x1,LSL #12",
        "mov x15,x29", "ldp x29,x30,[x15],#16",
        "ldur x19,[x29,#-8]", "fcvtzs x0,d0", "add x0,x0,x19",
        "mov x15,x29", "ldp x29,x30,[x15],#16", "ret");
    var leafFfi = fn(0x4900, "leaf_ffi",
        "stp x29,x30,[x15,#-16]!", "mov x29,x15",
        "mov x0,x1", "mov x1,x2",
        "str x29,[x15,#-8]!", "mov x29,x15", "and x15,x15,#-16", "mov sp,x15",
        "blr x16",
        "ldr x16,[x26,#0x680]", "sub sp,x16,#0x1,LSL #12",
        "mov x15,x29", "ldr x29,[x15],#8",
        "mov x15,x29", "ldp x29,x30,[x15],#16", "ret");
    var standaloneAlign = fn(0x4a00, "standalone_align",
        "stp x29,x30,[x15,#-16]!", "mov x29,x15",
        "sub x15,x15,x1", "and x15,x15,#-16", "mov x0,x15",
        "mov x15,x29", "ldp x29,x30,[x15],#16", "ret");

    require(ghidart.analysis.DartLeafCalls.isProvedEnter(p, a(0x4824))
        && ghidart.analysis.DartLeafCalls.isProvedAlign(p, a(0x4828))
        && ghidart.analysis.DartLeafCalls.isProvedLeave(p, a(0x4850)),
        "ARM64 CallLeafRuntime EnterCFrame/Align/LeaveCFrame must be proved");
    require(ghidart.analysis.DartLeafCalls.isProvedEnter(p, a(0x4914))
        && ghidart.analysis.DartLeafCalls.isProvedAlign(p, a(0x4918))
        && ghidart.analysis.DartLeafCalls.isProvedLeave(p, a(0x4930)),
        "ARM64 inline FFI str FP leaf bracket must be proved");
    require(!ghidart.analysis.DartLeafCalls.isProvedEnter(p, a(0x4a04))
        && !ghidart.analysis.DartLeafCalls.isProvedAlign(p, a(0x4a0c))
        && !ghidart.analysis.DartLeafCalls.isProvedLeave(p, a(0x4a18)),
        "standalone and x15, #-16 outside C-leaf bracket must NOT be proved");

    var set = new AddressSet();
    set.add(leafDouble.getBody());
    set.add(leafFfi.getBody());
    set.add(standaloneAlign.getBody());
    ghidart.analysis.DartThreadAnalyzer.publishThreadAccesses(p, set, monitor);
    require(Long.valueOf(0x6b8L).equals(ghidart.analysis.DartThreadAnalyzer.provedThreadOffset(p, "vm_tag")),
        "ARM64 C-leaf call must prove THR->vm_tag offset");

    var log = new MessageLog();
    var abi = new ghidart.analysis.DartAbiAnalyzer();
    var entries = new AddressSet();
    entries.add(leafDouble.getEntryPoint());
    entries.add(leafFfi.getEntryPoint());
    for (int pass = 0; pass < 2; pass++) {
      require(abi.added(p, entries, monitor, log), log.toString());
      var dblSig = readOverride(a(0x4838));
      require(dblSig != null && "__dart_arm64_leaf_c".equals(dblSig.getCallingConventionName())
          && dblSig.getArguments().length == 1
          && dblSig.getArguments()[0].getDataType() instanceof ghidra.program.model.data.DoubleDataType
          && dblSig.getReturnType() instanceof ghidra.program.model.data.DoubleDataType,
          "ARM64 double leaf contract mismatch: " + dblSig);
      var ffiSig = readOverride(a(0x4920));
      require(ffiSig != null && "__dart_arm64_leaf_c".equals(ffiSig.getCallingConventionName())
          && ffiSig.getArguments().length == 2
          && ffiSig.getReturnType().getLength() == 8,
          "ARM64 FFI leaf contract mismatch: " + ffiSig);
    }

    var dc = new ghidra.app.decompiler.DecompInterface();
    try {
      require(dc.openProgram(p), dc.getLastMessage());
      String dblC = dc.decompileFunction(leafDouble, 20, monitor).getDecompiledFunction().getC();
      require(dblC.contains("param_1") && dblC.contains("param_2")
          && !dblC.contains("unaff_LR") && !dblC.contains("auStack")
          && !dblC.contains("extraout_"),
          "ARM64 addrTied leaf caller lost parameters or leaked CFrame corruption:\n" + dblC);
      String alignC = dc.decompileFunction(standaloneAlign, 20, monitor).getDecompiledFunction().getC();
      require(alignC.contains("0xfffffffffffffff0") || alignC.contains("-0x10"),
          "standalone alignment outside C-leaf bracket lost bitwise mask:\n" + alignC);
    } finally {
      dc.dispose();
    }

    // Preserve USER_DEFINED override across reanalysis.
    var manual = new ghidra.program.model.data.FunctionDefinitionDataType(
        "manual_leaf", p.getDataTypeManager());
    manual.setReturnType(ghidra.program.model.data.IntegerDataType.dataType);
    ghidra.program.model.pcode.HighFunctionDBUtil.writeOverride(leafDouble, a(0x4838), manual);
    require(abi.added(p, entries, monitor, log), log.toString());
    var preserved = readOverride(a(0x4838));
    require(preserved != null && preserved.getArguments().length == 0
        && preserved.getReturnType().getLength() == 4,
        "ARM64 manual leaf override replaced during reanalysis");
  }

  // ARM64 Bool singletons (NULL+0x20/0x30) lift to DartTrue/DartFalse object
  // tokens (never C true/false, which would contradict bit-4 `>> 4 & 1` and
  // `^ 0x10` consumers), unrelated NULL/GPR adds stay untouched, and Dart
  // operators disambiguate.
  private void verifyBooleansAndOperators() throws Exception {
    var retBool = fn(0x4b00, "ret_bool",
        "cbz x1,0x4b0c", "add x0,x22,#0x20", "ret", "add x0,x22,#0x30", "ret");
    var bit4Bool = fn(0x4b20, "bit4_bool_consumer",
        "cbz x1,0x4b2c", "add x0,x22,#0x20", "b 0x4b30",
        "add x0,x22,#0x30", "tbnz w0,#4,0x4b3c", "mov x0,#1", "ret", "mov x0,#2", "ret");
    var otherAdd = fn(0x4b50, "non_bool_add",
        "add x0,x22,#0x40", "add x1,x1,#0x20", "add x0,x0,x1", "ret");
    var dc = new ghidra.app.decompiler.DecompInterface();
    try {
      require(dc.openProgram(p), dc.getLastMessage());
      String boolC = dc.decompileFunction(retBool, 20, monitor).getDecompiledFunction().getC();
      require(boolC.contains("DartTrue") && boolC.contains("DartFalse")
          && !boolC.contains("NULL + 0x20") && !boolC.contains("NULL + 0x30")
          && !boolC.contains("return true;") && !boolC.contains("return false;"),
          "ARM64 Bool singletons must lift to DartTrue/DartFalse:\n" + boolC);
      String bit4C = dc.decompileFunction(bit4Bool, 20, monitor).getDecompiledFunction().getC();
      require(bit4C.contains("DartTrue") && bit4C.contains("DartFalse")
          && !bit4C.contains("(uint)false") && !bit4C.contains("(uint)true"),
          "ARM64 Bool consumer with bit-4 test must use DartTrue/DartFalse, never C true/false:\n" + bit4C);
      String otherC = dc.decompileFunction(otherAdd, 20, monitor).getDecompiledFunction().getC();
      require(!otherC.contains("DartTrue") && !otherC.contains("DartFalse")
          && otherC.contains("NULL") && otherC.contains("0x60"),
          "Non-bool ARM64 adds must not lift to DartTrue/DartFalse:\n" + otherC);
    } finally {
      dc.dispose();
    }

    require("operator_add".equals(ghidart.listing.DartNamespaces.functionName("+"))
        && "operator_sub".equals(ghidart.listing.DartNamespaces.functionName("-"))
        && "operator_neg".equals(ghidart.listing.DartNamespaces.functionName("unary-"))
        && "operator_index".equals(ghidart.listing.DartNamespaces.functionName("[]"))
        && "operator_index_set".equals(ghidart.listing.DartNamespaces.functionName("[]="))
        && "operator_eq".equals(ghidart.listing.DartNamespaces.functionName("=="))
        && "operator_trunc_div".equals(ghidart.listing.DartNamespaces.functionName("~/"))
        && "dyn:operator_index".equals(ghidart.listing.DartNamespaces.functionName("dyn:[]"))
        && "MyExt|operator_add".equals(ghidart.listing.DartNamespaces.functionName("MyExt|+"))
        && "normalMethod".equals(ghidart.listing.DartNamespaces.functionName("normalMethod")),
        "Dart operator disambiguation mismatch");
  }

  // RC-7 regressions: reloaded-frame closure calls (with mismatch/clobber
  // counterexamples), frameless loop stack-limit checks (no phantom Stack[0x0]:1
  // param + locally-used x0 return recovery), and negative non-guard compare.
  private void verifyRc7Regressions(Address root,
      ghidra.program.model.util.StringPropertyMap facts) throws Exception {
    Address descRec = root.add(0x80);
    Address slotRec = root.add(0x88);
    facts.add(descRec, "{\"kind\":\"BaseObject\",\"baseRole\":\"cached_vm_object_2\",\"cachedDescriptor\":{\"types\":0,\"count\":2}}");
    facts.add(slotRec, "{\"kind\":\"TAGGED\",\"index\":3,\"bits\":0,\"stableTaggedBits\":0,\"poolRef\":42}");
    DartObjectGraph.link(p, slotRec, descRec, RefType.DATA);

    // Positive: closure reloaded from [FP, #-0x10] into TMP (pushed to [SP+8])
    // and into x0 before blr x2; compressed-compatible 4-byte field offset #0x1b.
    var closureOk = fn(0x4c00, "closure_reloaded_frame",
        "stp x29,x30,[x15,#-16]!", "mov x29,x15", "sub x15,x15,#0x20",
        "ldur x16,[x29,#-0x10]", "stp x1,x16,[x15]", "ldur x0,[x29,#-0x10]",
        "ldr x4,[x27,#0x18]", "ldur x2,[x0,#0x1b]", "blr x2",
        "mov x15,x29", "ldp x29,x30,[x15],#16", "ret");
    // Negative 1: TMP loaded from a DIFFERENT frame slot [FP, #-0x18].
    var closureMismatch = fn(0x4c40, "closure_slot_mismatch",
        "stp x29,x30,[x15,#-16]!", "mov x29,x15", "sub x15,x15,#0x20",
        "ldur x16,[x29,#-0x18]", "stp x1,x16,[x15]", "ldur x0,[x29,#-0x10]",
        "ldr x4,[x27,#0x18]", "ldur x2,[x0,#0x1b]", "blr x2",
        "mov x15,x29", "ldp x29,x30,[x15],#16", "ret");
    // Negative 2: [FP, #-0x10] overwritten between stp and reload into x0.
    var closureClobbered = fn(0x4c80, "closure_slot_clobbered",
        "stp x29,x30,[x15,#-16]!", "mov x29,x15", "sub x15,x15,#0x20",
        "ldur x16,[x29,#-0x10]", "stp x1,x16,[x15]", "stur x1,[x29,#-0x10]",
        "ldur x0,[x29,#-0x10]", "ldr x4,[x27,#0x18]", "ldur x2,[x0,#0x1b]", "blr x2",
        "mov x15,x29", "ldp x29,x30,[x15],#16", "ret");
    DartObjectGraph.link(p, a(0x4c18), slotRec, RefType.READ);
    DartObjectGraph.link(p, a(0x4c58), slotRec, RefType.READ);
    DartObjectGraph.link(p, a(0x4c9c), slotRec, RefType.READ);

    // Positive: frameless loop with stack-limit check and locally-used x0 return.
    var framelessLoop = fn(0x4d00, "frameless_loop",
        "mov x0,#0",
        "ldr x16,[x26,#0x48]", "cmp x15,x16", "b.ls 0x4d24",
        "cmp x0,x1", "b.ge 0x4d20",
        "add x0,x0,#1", "b 0x4d04",
        "ret",
        "stp x29,x30,[x15,#-16]!", "mov x29,x15",
        "ldr x30,[x26,#0x240]", "blr x30",
        "mov x15,x29", "ldp x29,x30,[x15],#16", "b 0x4d10");
    var loopCaller = fn(0x4d60, "calls_frameless_loop",
        "stp x29,x30,[x15,#-16]!", "mov x29,x15",
        "bl 0x4d00", "add x0,x0,#1",
        "ldp x29,x30,[x15],#16", "ret");
    // Negative: cmp x15, x16; b.ls without a stack-overflow slow path.
    var nonGuardCmp = fn(0x4da0, "non_guard_cmp",
        "ldr x16,[x26,#0x48]", "cmp x15,x16", "b.ls 0x4db0", "mov x0,#1", "ret");
    // Negative: locally-used x0 defined on only one branch must stay void.
    var partialDef = fn(0x4dc0, "partial_x0_def",
        "cbz x1,0x4dcc", "mov x0,#1", "str x0,[x2]", "ret");
    var partialCaller = fn(0x4de0, "calls_partial_x0",
        "stp x29,x30,[x15,#-16]!", "mov x29,x15",
        "bl 0x4dc0", "add x0,x0,#1",
        "ldp x29,x30,[x15],#16", "ret");

    require(ghidart.analysis.DartArm64Helpers.isProvedStackLimitCompare(p, a(0x4d08)),
        "ARM64 frameless loop stack-limit compare must be proved");
    require(!ghidart.analysis.DartArm64Helpers.isProvedStackLimitCompare(p, a(0x4da4)),
        "ARM64 non-guard cmp x15,x16 must NOT be proved");

    var thrSet = new AddressSet(framelessLoop.getBody());
    ghidart.analysis.DartThreadAnalyzer.publishThreadAccesses(p, thrSet, monitor);

    var abi = new ghidart.analysis.DartAbiAnalyzer();
    var log = new MessageLog();
    var entries = new AddressSet();
    for (var f : new Function[] {closureOk, closureMismatch, closureClobbered,
        framelessLoop, loopCaller, partialDef, partialCaller}) {
      entries.add(f.getEntryPoint());
    }
    require(abi.added(p, entries, monitor, log), log.toString());

    var okSig = readOverride(a(0x4c20));
    require(okSig != null && "__dart_args_0".equals(okSig.getCallingConventionName())
        && okSig.getArguments().length == 3
        && "closure".equals(okSig.getArguments()[2].getName()),
        "ARM64 reloaded-frame closure call must recover __dart_args_0: " + okSig);
    require(readOverride(a(0x4c60)) == null,
        "ARM64 closure with mismatched frame slot must NOT match");
    require(readOverride(a(0x4ca4)) == null,
        "ARM64 closure with clobbered frame slot must NOT match");

    require(framelessLoop.getParameterCount() == 1,
        "Frameless ARM64 loop must not invent phantom Stack[0x0]:1 param: "
            + framelessLoop.getPrototypeString(false, true));
    require(framelessLoop.getReturn().getVariableStorage().equals(DartTarget.wordResult(p)),
        "Frameless ARM64 loop must recover x0 return: "
            + framelessLoop.getPrototypeString(false, true));
    require(partialDef.getReturn().getVariableStorage().isUnassignedStorage(),
        "Partial x0 definition must remain void: " + partialDef.getPrototypeString(false, true));

    var dc = new ghidra.app.decompiler.DecompInterface();
    try {
      require(dc.openProgram(p), dc.getLastMessage());
      String loopC = dc.decompileFunction(framelessLoop, 20, monitor).getDecompiledFunction().getC();
      require(loopC.contains("dart_current_sp()") && !loopC.contains("param_2")
          && loopC.contains("return "),
          "Frameless ARM64 loop decompilation failed:\n" + loopC);
      String callerC = dc.decompileFunction(loopCaller, 20, monitor).getDecompiledFunction().getC();
      require(callerC.contains("frameless_loop(param_1)") && callerC.contains("+ 1"),
          "Caller of frameless ARM64 loop lost single arg or return:\n" + callerC);
    } finally {
      dc.dispose();
    }
  }

  private void verifyTryCatchRecovery() throws Exception {
    // Callee taking 1 arg (x1) and returning x0.
    var callee = fn(0x4e20, "try_callee",
        "add x0,x1,#5", "ret");
    // 1. Returning catch block: try { return callee(x1); } catch (e, st) { return e + st; }
    //    0x4e40..0x4e5b normal path; 0x4e5c..0x4e6f catch handler (unreached by normal branches).
    var asm = Assemblers.getAssembler(p);
    asm.assemble(a(0x4e40),
        "stp x29,x30,[x15,#-16]!", "mov x29,x15", "sub x15,x15,#0x10",
        "bl 0x4e20",
        "mov x15,x29", "ldp x29,x30,[x15],#16", "ret");
    asm.assemble(a(0x4e5c),
        "sub x15,x29,#0x10", "add x0,x0,x1",
        "mov x15,x29", "ldp x29,x30,[x15],#16", "ret");
    var retCatch = p.getFunctionManager().createFunction("try_returning_catch", a(0x4e40),
        new AddressSet(a(0x4e40), a(0x4e6f)), SourceType.ANALYSIS);
    p.getSymbolTable().createLabel(a(0x4e5c), "entry_catch_p1c", retCatch, SourceType.ANALYSIS);
    // 2. Rejoining catch block: try { r = callee(x1); } catch (e) { r = e; } return r + 7;
    //    0x4e80..0x4e9f normal + join; 0x4ea0..0x4eab catch rejoining at 0x4e90.
    asm.assemble(a(0x4e80),
        "stp x29,x30,[x15,#-16]!", "mov x29,x15", "sub x15,x15,#0x10",
        "bl 0x4e20",
        "add x0,x0,#7",
        "mov x15,x29", "ldp x29,x30,[x15],#16", "ret");
    asm.assemble(a(0x4ea0),
        "sub x15,x29,#0x10", "add x0,x0,#0x20", "b 0x4e90");
    var joinCatch = p.getFunctionManager().createFunction("try_rejoining_catch", a(0x4e80),
        new AddressSet(a(0x4e80), a(0x4eab)), SourceType.ANALYSIS);
    // 3. Negative: ordinary non-try call + out-of-body handler address rejected safely.
    var nonTry = fn(0x4ec0, "non_try_caller",
        "stp x29,x30,[x15,#-16]!", "mov x29,x15",
        "bl 0x4e20",
        "ldp x29,x30,[x15],#16", "ret");

    var tryRanges = new AddressSet(a(0x4e20), a(0x4eff));
    var edges = new java.util.LinkedHashMap<Address, Address>();
    edges.put(a(0x4e4c), a(0x4e5c)); // bl 0x4e20 -> returning catch
    edges.put(a(0x4e8c), a(0x4ea0)); // bl 0x4e20 -> rejoining catch
    edges.put(a(0x4ec8), a(0x4e5c)); // out-of-body handler -> must be rejected by handlerForCall
    ghidart.analysis.DartExceptionEdges.publish(p, tryRanges, edges, monitor);

    require(a(0x4e5c).equals(ghidart.analysis.DartExceptionEdges.handlerForCall(p, a(0x4e4c))),
        "In-body try edge must resolve");
    require(ghidart.analysis.DartExceptionEdges.handlerForCall(p, a(0x4ec8)) == null,
        "Out-of-body try handler must be rejected");
    require(DartProgramFacts.functionIssues(p, retCatch).stream()
        .noneMatch(s -> s.contains("can omit this path")),
        "Wired exception entry must not emit stale omission warning: "
            + DartProgramFacts.functionIssues(p, retCatch));
    require(DartProgramFacts.functionIssues(p, retCatch).stream()
        .anyMatch(s -> s.contains("CatchEntryMoves")),
        "Wired exception entry must honestly report un-replayed CatchEntryMoves: "
            + DartProgramFacts.functionIssues(p, retCatch));
    // Un-injectable edge (call with no fallthrough inside body) must NOT suppress omission warning!
    var tailCallNoFall = fn(0x4ef0, "try_tail_no_fall",
        "bl 0x4e20");
    var tailCatch = fn(0x4ef4, "try_tail_catch_body", "mov x0,#0", "ret");
    p.getFunctionManager().removeFunction(tailCatch.getEntryPoint());
    tailCallNoFall.setBody(new AddressSet(a(0x4ef0), a(0x4ef3)));
    tailCallNoFall.getBody(); // keep fallthrough 0x4ef4 outside body
    var noFallBody = new AddressSet(a(0x4ef0), a(0x4ef3));
    noFallBody.add(a(0x4ef8), a(0x4eff));
    Assemblers.getAssembler(p).assemble(a(0x4ef8), "mov x0,#0", "ret");
    tailCallNoFall.setBody(noFallBody);
    p.getSymbolTable().createLabel(a(0x4ef8), "entry_catch_nofall", SourceType.ANALYSIS);
    var noFallEdges = new java.util.LinkedHashMap<Address, Address>();
    noFallEdges.put(a(0x4ef0), a(0x4ef8));
    ghidart.analysis.DartExceptionEdges.publish(p, noFallBody, noFallEdges, monitor);
    require(DartProgramFacts.functionIssues(p, tailCallNoFall).stream()
        .anyMatch(s -> s.contains("can omit this path")),
        "Un-injectable try edge (fallthrough outside body) must NOT suppress omission warning: "
            + DartProgramFacts.functionIssues(p, tailCallNoFall));

    var abi = new ghidart.analysis.DartAbiAnalyzer();
    var log = new MessageLog();
    var entries = new AddressSet();
    for (var f : new Function[] {callee, retCatch, joinCatch, nonTry}) entries.add(f.getEntryPoint());
    require(abi.added(p, entries, monitor, log), log.toString());

    require(retCatch.getParameterCount() == 1,
        "Wired catch using x1 must not leak a fake parameter: "
            + retCatch.getPrototypeString(false, true));

    var dc = new ghidra.app.decompiler.DecompInterface();
    try {
      require(dc.openProgram(p), dc.getLastMessage());
      String retC = dc.decompileFunction(retCatch, 20, monitor).getDecompiledFunction().getC();
      require(retC.contains("dart_exception_thrown()") && retC.contains("dart_caught_exception()")
          && retC.contains("dart_caught_stack_trace()") && !retC.contains("param_2")
          && !retC.contains("Switch with 1 destination"),
          "ARM64 returning catch decompilation failed:\n" + retC);
      String joinC = dc.decompileFunction(joinCatch, 20, monitor).getDecompiledFunction().getC();
      require(joinC.contains("dart_exception_thrown()") && joinC.contains("dart_caught_exception()")
          && joinC.contains("0x20") && joinC.contains("+ 7"),
          "ARM64 rejoining catch decompilation failed:\n" + joinC);
      String nonTryC = dc.decompileFunction(nonTry, 20, monitor).getDecompiledFunction().getC();
      require(!nonTryC.contains("dart_exception_thrown()")
          && !nonTryC.contains("dart_caught_exception()"),
          "Out-of-body/non-try call must stay clean:\n" + nonTryC);
    } finally {
      dc.dispose();
    }
  }

  private void verifyRc8Regressions(Address root,
      ghidra.program.model.util.StringPropertyMap facts) throws Exception {
    p.getOptions("ghidart.L2").setInt("isolate.cidBits", 20);
    p.getOptions("ghidart.L2").setString("ghidart.L2.isolate.cids",
        "{\"immutableArray\":91,\"array\":90,\"type\":49,\"functionType\":50,\"clazz\":5,\"function\":7}");

    // --- RC-8a: Direct ArgumentsDescriptor call to a forwarding wrapper ---
    facts.add(root.add(40 * 8), "{\"baseRole\":\"null\"}");
    facts.add(root.add(41 * 8), "{\"integer\":0}");
    facts.add(root.add(42 * 8), "{\"integer\":2}");
    // ImmutableArray [typeArgs=null, types=0, count=2, size=0, pos=2, sentinel=null] -> 2 reg args, 0 stack
    facts.add(root.add(43 * 8),
        "{\"serialized\":{\"refId\":43,\"cid\":91,\"references\":[40,41,42,41,42,40]}}");
    facts.add(root.add(44 * 8),
        "{\"kind\":\"TAGGED\",\"index\":5,\"bits\":0,\"stableTaggedBits\":0,\"poolRef\":42}");
    DartObjectGraph.link(p, root.add(44 * 8), root.add(43 * 8), RefType.DATA);

    fn(0x5000, "rc8_fwd_deep", "add x0,x1,x2", "ret");
    // Forwarding wrapper reads ARGS in its entry block but never reads x1/x2 directly.
    var fwdWrap = fn(0x5020, "rc8_fwd_wrap",
        "stp x29,x30,[x15,#-16]!", "mov x29,x15",
        "ldur x0,[x4,#0x1f]", "bl 0x5000",
        "mov x15,x29", "ldp x29,x30,[x15],#16", "ret");
    var fwdOk = fn(0x5050, "rc8_fwd_caller_ok",
        "stp x29,x30,[x15,#-16]!", "mov x29,x15",
        "mov x1,#11", "mov x2,#22", "ldr x4,[x27,#0x28]", "bl 0x5020",
        "mov x15,x29", "ldp x29,x30,[x15],#16", "ret");
    var fwdFpNeg = fn(0x5080, "rc8_fwd_caller_fp_neg",
        "stp x29,x30,[x15,#-16]!", "mov x29,x15",
        "mov x1,#11", "mov x2,#22", "ldr d0,[x27,#0x8]", "ldr x4,[x27,#0x28]", "bl 0x5020",
        "mov x15,x29", "ldp x29,x30,[x15],#16", "ret");
    DartObjectGraph.link(p, a(0x5060), root.add(44 * 8), RefType.READ);
    DartObjectGraph.link(p, a(0x5094), root.add(44 * 8), RefType.READ);

    // --- RC-8b: Smi-guarded stack-passed ArgumentsDescriptor GDT dispatch ---
    facts.add(root.add(45 * 8),
        "{\"kind\":\"BaseObject\",\"baseRole\":\"cached_vm_object_1\",\"cachedDescriptor\":{\"types\":0,\"count\":1}}");
    facts.add(root.add(46 * 8),
        "{\"kind\":\"TAGGED\",\"index\":6,\"bits\":0,\"stableTaggedBits\":0,\"poolRef\":42}");
    DartObjectGraph.link(p, root.add(46 * 8), root.add(45 * 8), RefType.DATA);

    // Positive 1: stack store at Smi-guard join (like getDeviceName stdout.toString()).
    var smiPost = fn(0x50c0, "rc8_smi_stack_post",
        "stp x29,x30,[x15,#-16]!", "mov x29,x15", "sub x15,x15,#0x10",
        "mov x0,#0x3c", "tbz w1,#0,0x50dc",
        "ldur x0,[x1,#-1]", "ubfx x0,x0,#12,#20",
        "str x1,[x15]", "ldr x4,[x27,#0x30]",
        "add x30,x0,#0x10", "ldr x30,[x21,x30,LSL #3]", "blr x30",
        "mov x15,x29", "ldp x29,x30,[x15],#16", "ret");
    // Positive 2: stack store BEFORE Smi-guard diamond.
    var smiPre = fn(0x5110, "rc8_smi_stack_pre",
        "stp x29,x30,[x15,#-16]!", "mov x29,x15", "sub x15,x15,#0x10",
        "str x1,[x15]", "mov x0,#0x3c", "tbz w1,#0,0x5130",
        "ldur x0,[x1,#-1]", "ubfx x0,x0,#12,#20",
        "ldr x4,[x27,#0x30]", "add x30,x0,#0x10", "ldr x30,[x21,x30,LSL #3]", "blr x30",
        "mov x15,x29", "ldp x29,x30,[x15],#16", "ret");
    // Negative: receiver clobbered between Smi-guard join and stack store.
    var smiClob = fn(0x5160, "rc8_smi_stack_clobber_neg",
        "stp x29,x30,[x15,#-16]!", "mov x29,x15", "sub x15,x15,#0x10",
        "mov x0,#0x3c", "tbz w1,#0,0x517c",
        "ldur x0,[x1,#-1]", "ubfx x0,x0,#12,#20",
        "mov x1,#5", "str x1,[x15]", "ldr x4,[x27,#0x30]",
        "add x30,x0,#0x10", "ldr x30,[x21,x30,LSL #3]", "blr x30",
        "mov x15,x29", "ldp x29,x30,[x15],#16", "ret");
    DartObjectGraph.link(p, a(0x50e0), root.add(46 * 8), RefType.READ);
    DartObjectGraph.link(p, a(0x5130), root.add(46 * 8), RefType.READ);
    DartObjectGraph.link(p, a(0x5184), root.add(46 * 8), RefType.READ);

    // --- RC-8c: FieldInitializer, closure-tail caller, and GDT selector overrides ---
    var fieldInit = fn(0x51b0, "rc8_field_init",
        "stp x29,x30,[x15,#-16]!", "mov x29,x15", "blr x30",
        "mov x15,x29", "ldp x29,x30,[x15],#16", "ret");
    var extCallee = fn(0x51e0, "rc8_ext_callee",
        "stp x29,x30,[x15,#-16]!", "mov x29,x15", "blr x30",
        "mov x15,x29", "ldp x29,x30,[x15],#16", "ret");
    var extClosure = fn(0x5210, "rc8_ext_closure",
        "stp x29,x30,[x15,#-16]!", "mov x29,x15", "bl 0x51e0",
        "mov x15,x29", "ldp x29,x30,[x15],#16", "ret");
    var superWord = fn(0x5240, "rc8_super_word", "mov x0,#42", "ret");
    var subWord = fn(0x5260, "rc8_sub_word",
        "stp x29,x30,[x15,#-16]!", "mov x29,x15", "blr x30",
        "mov x15,x29", "ldp x29,x30,[x15],#16", "ret");
    var superDbl = fn(0x5280, "rc8_super_dbl", "ldr d0,[x27,#0x8]", "ret");
    var subDbl = fn(0x52a0, "rc8_sub_dbl",
        "stp x29,x30,[x15,#-16]!", "mov x29,x15", "blr x30",
        "mov x15,x29", "ldp x29,x30,[x15],#16", "ret");
    var superVoid = fn(0x52c0, "rc8_super_void", "ret");
    var subVoid = fn(0x52e0, "rc8_sub_void",
        "stp x29,x30,[x15,#-16]!", "mov x29,x15", "blr x30",
        "mov x15,x29", "ldp x29,x30,[x15],#16", "ret");
    var sibWord = fn(0x5300, "rc8_sib_word", "mov x0,#7", "ret");
    var subSib = fn(0x5320, "rc8_sub_sib",
        "stp x29,x30,[x15,#-16]!", "mov x29,x15", "blr x30",
        "mov x15,x29", "ldp x29,x30,[x15],#16", "ret");

    // L2 hierarchy: Object(50,cid=102) <- Super(52,cid=190) <- { Sub(54,cid=200), Sibling(55,cid=201) }
    facts.add(root.add(50 * 8), "{\"kind\":\"Class\",\"object\":{\"refId\":50,\"classId\":102,\"superTypeRefId\":1}}");
    facts.add(root.add(51 * 8), "{\"type\":{\"refId\":51,\"cid\":49},\"typeClassRef\":50}");
    facts.add(root.add(52 * 8), "{\"kind\":\"Class\",\"object\":{\"refId\":52,\"classId\":190,\"superTypeRefId\":51}}");
    facts.add(root.add(53 * 8), "{\"type\":{\"refId\":53,\"cid\":49},\"typeClassRef\":52}");
    facts.add(root.add(54 * 8), "{\"kind\":\"Class\",\"object\":{\"refId\":54,\"classId\":200,\"superTypeRefId\":53}}");
    facts.add(root.add(55 * 8), "{\"kind\":\"Class\",\"object\":{\"refId\":55,\"classId\":201,\"superTypeRefId\":53}}");
    // Non-void signature (ref 56 -> type 51)
    facts.add(root.add(56 * 8), "{\"signature\":{\"refId\":56,\"numFixed\":0,\"numOptional\":0,\"hasImplicit\":false,\"resultTypeRefId\":51}}");
    // FieldInitializer & ClosureFunction
    facts.add(root.add(57 * 8), "{\"kind\":\"Function\",\"functionInfo\":{\"refId\":57,\"ownerRefId\":0,\"nameRefId\":60,\"signatureRefId\":1,\"isStatic\":true,\"hasThis\":false,\"role\":\"FieldInitializer\"}}");
    DartObjectGraph.link(p, root.add(57 * 8), fieldInit.getEntryPoint(), RefType.DATA);
    facts.add(root.add(58 * 8), "{\"kind\":\"Function\",\"functionInfo\":{\"refId\":58,\"ownerRefId\":0,\"nameRefId\":60,\"signatureRefId\":56,\"isStatic\":false,\"hasThis\":false,\"role\":\"ClosureFunction\"}}");
    DartObjectGraph.link(p, root.add(58 * 8), extClosure.getEntryPoint(), RefType.DATA);
    // Interned method names: 60=wordProp, 61=dblProp, 62=voidMeth, 63=sibProp
    for (int r = 60; r <= 63; r++) facts.add(root.add(r * 8), "{\"kind\":\"String\"}");
    // Helper to wire Function + owner + name + DispatchCodeIndex
    long[][] methods = {
        {70, 52, 60, 240, 0x5240}, {71, 54, 60, 250, 0x5260}, // sel = 50 (word)
        {72, 52, 61, 250, 0x5280}, {73, 54, 61, 260, 0x52a0}, // sel = 60 (double)
        {74, 52, 62, 260, 0x52c0}, {75, 54, 62, 270, 0x52e0}, // sel = 70 (void)
        {76, 55, 63, 281, 0x5300}, {77, 54, 63, 280, 0x5320}, // sel = 80 (sibling word)
    };
    for (int i = 0; i < methods.length; i++) {
      long fnRef = methods[i][0], clsRef = methods[i][1], nameRef = methods[i][2],
          slot = methods[i][3], codeOff = methods[i][4];
      long dciRef = 80 + i;
      facts.add(root.add(fnRef * 8), "{\"kind\":\"Function\",\"functionInfo\":{\"refId\":" + fnRef
          + ",\"ownerRefId\":" + clsRef + ",\"nameRefId\":" + nameRef
          + ",\"signatureRefId\":1,\"isStatic\":false,\"hasThis\":true,\"role\":\"GetterFunction\"}}");
      DartObjectGraph.link(p, root.add(fnRef * 8), a(codeOff), RefType.DATA);
      DartObjectGraph.link(p, root.add(fnRef * 8), root.add(clsRef * 8), RefType.DATA);
      DartObjectGraph.link(p, root.add(fnRef * 8), root.add(nameRef * 8), RefType.DATA);
      facts.add(root.add(dciRef * 8), "{\"kind\":\"DispatchCodeIndex\",\"index\":" + slot
          + ",\"name\":\"dispatch[" + slot + "]\",\"target\":\"" + a(codeOff) + "\"}");
      DartObjectGraph.link(p, root.add(dciRef * 8), a(codeOff), RefType.DATA);
    }

    // Notice rc8_fwd_deep and super/sib targets are NOT in `entries`: RC-8a must
    // still protect fwdOk, and RC-8c must resolve super/sib returns on demand.
    var entries = new AddressSet();
    for (var f : new Function[] {fwdWrap, fwdOk, fwdFpNeg, smiPost, smiPre, smiClob,
        fieldInit, extCallee, subWord, subDbl, subVoid, subSib}) {
      entries.add(f.getEntryPoint());
    }
    var log = new MessageLog();
    require(new ghidart.analysis.DartAbiAnalyzer().added(p, entries, monitor, log), log.toString());

    // Verify RC-8a
    var fwdSig = readOverride(a(0x5064));
    require(fwdSig != null && "__dart_args_2".equals(fwdSig.getCallingConventionName())
        && fwdSig.getArguments().length == 3,
        "ARM64 forwarding descriptor wrapper must recover __dart_args_2: " + fwdSig);
    require(readOverride(a(0x5098)) == null,
        "ARM64 forwarding descriptor call with prepared d0 must NOT install CPU-only __dart_args_2");

    // Verify RC-8b
    var postSig = readOverride(a(0x50ec));
    require(postSig != null && "__dart_args_0".equals(postSig.getCallingConventionName())
        && postSig.getArguments().length == 2
        && "receiver".equals(postSig.getArguments()[1].getName()),
        "ARM64 Smi-guarded stack descriptor GDT (post-join store) failed: " + postSig);
    var preSig = readOverride(a(0x513c));
    require(preSig != null && "__dart_args_0".equals(preSig.getCallingConventionName())
        && preSig.getArguments().length == 2
        && "receiver".equals(preSig.getArguments()[1].getName()),
        "ARM64 Smi-guarded stack descriptor GDT (pre-diamond store) failed: " + preSig);
    require(readOverride(a(0x5190)) == null,
        "ARM64 Smi-guarded stack GDT with clobbered receiver must NOT match");

    // Verify RC-8c
    var word = DartTarget.wordResult(p);
    var dbl = DartTarget.resultStorage(p, DoubleDataType.dataType);
    require(fieldInit.getReturn().getVariableStorage().equals(word),
        "ARM64 FieldInitializer indirect tail must recover x0 word: "
            + fieldInit.getPrototypeString(false, true));
    require(extCallee.getReturn().getVariableStorage().equals(word),
        "ARM64 callee tail-returned by non-void ClosureFunction must recover x0 word: "
            + extCallee.getPrototypeString(false, true));
    require(subWord.getReturn().getVariableStorage().equals(word),
        "ARM64 GDT ancestor word override must recover x0 word: "
            + subWord.getPrototypeString(false, true));
    require(subDbl.getReturn().getVariableStorage().equals(dbl)
        && subDbl.getReturnType() instanceof DoubleDataType,
        "ARM64 GDT ancestor double override must recover d0 double: "
            + subDbl.getPrototypeString(false, true));
    require(subVoid.getReturn().getVariableStorage().isUnassignedStorage(),
        "ARM64 GDT ancestor void override must stay void: "
            + subVoid.getPrototypeString(false, true));
    require(subSib.getReturn().getVariableStorage().equals(word),
        "ARM64 GDT sibling word override must recover x0 word: "
            + subSib.getPrototypeString(false, true));
    require(superWord != null && superDbl != null && superVoid != null && sibWord != null, "used");

    // --- RC-9: SwitchableCall / UnlinkedCall (generic dyn:cast + negative mismatch) ---
    // Descriptor [types=2, count=1, size=1, pos=1] -> stack=["receiver","typeArguments"], recvSlot=0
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

    // Positive: stp x1,x2,[VMSP]; mov ARGS,#0; ldr x0,[VMSP]; ldp LR,x5,[x27,#0x40]; blr LR
    var swOk = fn(0x5360, "rc9_switchable_ok",
        "stp x29,x30,[x15,#-16]!", "mov x29,x15", "sub x15,x15,#0x10",
        "stp x1,x2,[x15]", "mov x4,#0", "ldr x0,[x15]",
        "ldp x30,x5,[x27,#0x40]", "blr x30",
        "mov x15,x29", "ldp x29,x30,[x15],#16", "ret");
    // Negative: wrong receiver reload offset ([VMSP,#8] instead of [VMSP,#0]).
    var swBad = fn(0x53a0, "rc9_switchable_bad_off",
        "stp x29,x30,[x15,#-16]!", "mov x29,x15", "sub x15,x15,#0x10",
        "stp x1,x2,[x15]", "mov x4,#0", "ldr x0,[x15,#8]",
        "ldp x30,x5,[x27,#0x40]", "blr x30",
        "mov x15,x29", "ldp x29,x30,[x15],#16", "ret");
    DartObjectGraph.link(p, a(0x5378), root.add(93 * 8), RefType.READ);
    DartObjectGraph.link(p, a(0x5378), root.add(94 * 8), RefType.READ);
    DartObjectGraph.link(p, a(0x53b8), root.add(93 * 8), RefType.READ);
    DartObjectGraph.link(p, a(0x53b8), root.add(94 * 8), RefType.READ);

    var swEntries = new AddressSet();
    swEntries.add(swOk.getEntryPoint());
    swEntries.add(swBad.getEntryPoint());
    require(new ghidart.analysis.DartAbiAnalyzer().added(p, swEntries, monitor, log), log.toString());

    var swSig = readOverride(a(0x537c));
    require(swSig != null && "__dart_stack_args".equals(swSig.getCallingConventionName())
        && swSig.getArguments().length == 2
        && "receiver".equals(swSig.getArguments()[0].getName())
        && "typeArguments".equals(swSig.getArguments()[1].getName()),
        "ARM64 SwitchableCall must recover __dart_stack_args(receiver, typeArguments): " + swSig);
    require("SwitchableCall: dyn:cast".equals(
        p.getListing().getComment(ghidra.program.model.listing.CommentType.PRE, a(0x537c))),
        "ARM64 SwitchableCall must attach selector PRE comment");
    require(readOverride(a(0x53bc)) == null,
        "ARM64 SwitchableCall with wrong receiver stack offset must NOT match");
    // Preserve custom user PRE comment on reanalysis.
    p.getListing().setComment(a(0x537c), ghidra.program.model.listing.CommentType.PRE, "user note");
    require(new ghidart.analysis.DartAbiAnalyzer().added(p, swEntries, monitor, log), log.toString());
    require("user note".equals(
        p.getListing().getComment(ghidra.program.model.listing.CommentType.PRE, a(0x537c))),
        "SwitchableCall reanalysis must preserve user PRE comment");

    // --- RC-10: L2-stamped 0-param Setter must NOT be skipped by localCallGraph / Parameter ID ---
    var rc10Setter = fn(0x5400, "rc10_setter",
        "stur x2,[x1,#0x17]", "mov x0,x22", "ret");
    var rc10Caller = fn(0x5420, "rc10_caller",
        "stp x29,x30,[x15,#-16]!", "mov x29,x15",
        "mov x2,x1", "ldr x1,[x26,#0x70]", "bl 0x5400",
        "mov x0,x22", "mov x15,x29", "ldp x29,x30,[x15],#16", "ret");
    var rc10Unrelated = fn(0x5460, "rc10_unrelated_analysis",
        "stur x2,[x1,#0x17]", "ret");
    var rc10OtherCaller = fn(0x5480, "rc10_other_caller",
        "stp x29,x30,[x15,#-16]!", "mov x29,x15", "bl 0x5460",
        "mov x15,x29", "ldp x29,x30,[x15],#16", "ret");
    // Attach SetterFunction L2 fact to rc10Setter and simulate older DB's ANALYSIS void(void) stamp.
    facts.add(root.add(100 * 8),
        "{\"functionInfo\":{\"refId\":100,\"ownerRefId\":0,\"signatureRefId\":0,\"role\":\"SetterFunction\",\"hasThis\":true}}");
    DartObjectGraph.link(p, root.add(100 * 8), rc10Setter.getEntryPoint(), RefType.DATA);
    rc10Setter.setReturn(ghidra.program.model.data.VoidDataType.dataType,
        ghidra.program.model.listing.VariableStorage.VOID_STORAGE, SourceType.ANALYSIS);
    rc10Unrelated.setReturn(ghidra.program.model.data.VoidDataType.dataType,
        ghidra.program.model.listing.VariableStorage.VOID_STORAGE, SourceType.ANALYSIS);
    var rc10Scope = ghidart.analysis.DartAbiAnalyzer.localCallGraph(p, rc10Caller, monitor, log);
    require(rc10Scope.contains(rc10Setter.getEntryPoint()),
        "ARM64 localCallGraph must include unanalyzed L2-stamped SetterFunction");
    var rc10NegScope = ghidart.analysis.DartAbiAnalyzer.localCallGraph(p, rc10OtherCaller, monitor, log);
    require(!rc10NegScope.contains(rc10Unrelated.getEntryPoint()),
        "ARM64 localCallGraph must NOT touch unrelated ANALYSIS 0-param function");
    require(new ghidart.analysis.DartAbiAnalyzer().added(p, rc10Scope, monitor, log), log.toString());
    require(rc10Setter.getParameterCount() == 2,
        "ARM64 L2-stamped setter must recover 2 params: " + rc10Setter.getPrototypeString(false, true));
    require(rc10Caller.getParameterCount() == 1,
        "ARM64 caller passing param to setter must keep its param: "
            + rc10Caller.getPrototypeString(false, true));
    // Verify provedReturns preserves DEFAULT signatureSource on a fresh setter.
    var rc10FreshSetter = fn(0x54a0, "rc10_fresh_setter", "stur x2,[x1,#0x17]", "mov x0,x22", "ret");
    rc10FreshSetter.setSignatureSource(SourceType.DEFAULT);
    facts.add(root.add(101 * 8),
        "{\"functionInfo\":{\"refId\":101,\"ownerRefId\":0,\"signatureRefId\":0,\"role\":\"SetterFunction\",\"hasThis\":true}}");
    DartObjectGraph.link(p, root.add(101 * 8), rc10FreshSetter.getEntryPoint(), RefType.DATA);
    ghidart.analysis.DartStubContracts.provedReturns(p, java.util.List.of(rc10FreshSetter), monitor);
    require(rc10FreshSetter.getSignatureSource() == SourceType.DEFAULT
        && rc10FreshSetter.getReturnType() instanceof ghidra.program.model.data.VoidDataType,
        "ARM64 provedReturns must keep DEFAULT signatureSource when stamping fresh setter");

    // --- RC-11: Scalar GDT selector offset matching a RAM function address must NOT become a symbol ---
    // 0x5360 is rc9_switchable_ok; adding 0x5360 as a GDT index must stay 0x5360, not rc9_switchable_ok.
    var rc11Fn = fn(0x54c0, "rc11_gdt_scalar_offset",
        "stp x29,x30,[x15,#-16]!", "mov x29,x15",
        "ldur x0,[x1,#-1]", "ubfx x0,x0,#12,#20",
        "mov x17,#0x5360", "add x30,x0,x17",
        "ldr x30,[x21,x30,LSL #3]", "blr x30",
        "mov x15,x29", "ldp x29,x30,[x15],#16", "ret");
    var rc11Decomp = new ghidra.app.decompiler.DecompInterface();
    try {
      require(rc11Decomp.openProgram(p), rc11Decomp.getLastMessage());
      var rc11Res = rc11Decomp.decompileFunction(rc11Fn, 20, monitor);
      require(rc11Res.decompileCompleted(), rc11Res.getErrorMessage());
      String rc11C = rc11Res.getDecompiledFunction().getC();
      require(!rc11C.contains("rc9_switchable_ok"),
          "ARM64 scalar GDT offset 0x5360 must NOT turn into fake RAM symbol: " + rc11C);
    } finally {
      rc11Decomp.dispose();
    }

    // --- RC-12: Cross-scope VM Code bridge + SubtypeTestCache / InstanceOf / InstantiateType ABIs ---
    var stc6 = fn(0x5500, "Stub_Subtype6TestCache",
        "ldur x7,[x3,#7]", "cmp x2,x7", "cmp x1,x7", "mov x7,x22", "ret");
    var stc2 = fn(0x5520, "Stub_Subtype2TestCache",
        "ldur x7,[x3,#7]", "cmp x0,x7", "mov x7,x22", "ret");
    var instOf = fn(0x5540, "Stub_InstanceOf", "add x0,x22,#0x20", "ret");
    var instType = fn(0x5560, "Stub_InstantiateTypeNonNullableFunctionTypeParameter",
        "ldur x0,[x3,#7]", "ret");
    // Wire 2-hop cross-scope bridge: poolSlot -> bridge(fact=null) -> vmCode(kind="Code") -> fn + RootReference
    var vmRoot = p.getAddressFactory().getAddressSpace("OTHER").getAddress(0x100001000L);
    Object[][] rc12Specs = {
        {110, 111, 10, stc6.getEntryPoint(), "stub.Subtype6TestCache"},
        {112, 113, 11, stc2.getEntryPoint(), "stub.Subtype2TestCache"},
        {114, 115, 12, instOf.getEntryPoint(), "stub.InstanceOf"},
        {116, 117, 13, instType.getEntryPoint(), "stub.InstantiateTypeNonNullableFunctionTypeParameter"},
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
    var rc12Caller6 = fn(0x5580, "rc12_caller_stc6",
        "stp x29,x30,[x15,#-16]!", "mov x29,x15",
        "mov x0,x1", "mov x1,x2", "mov x2,x22", "ldr x3,[x27,#0x50]",
        "ldr x30,[x27,#0x58]", "ldur x30,[x30,#7]", "blr x30",
        "cmp x7,x22", "b.ne 0x55bc",
        "ldr x8,[x27,#0x60]", "ldr x30,[x27,#0x68]", "ldur x30,[x30,#7]", "blr x30",
        "b 0x55c0", "mov x0,x7",
        "mov x15,x29", "ldp x29,x30,[x15],#16", "ret");
    var rc12Caller2 = fn(0x5600, "rc12_caller_stc2",
        "stp x29,x30,[x15,#-16]!", "mov x29,x15",
        "mov x0,x1", "ldr x3,[x27,#0x50]",
        "ldr x30,[x27,#0x70]", "ldur x30,[x30,#7]", "blr x30",
        "mov x0,x7", "mov x15,x29", "ldp x29,x30,[x15],#16", "ret");
    var rc12CallerInst = fn(0x5640, "rc12_caller_inst",
        "stp x29,x30,[x15,#-16]!", "mov x29,x15",
        "mov x2,x22", "ldr x3,[x27,#0x78]",
        "ldr x30,[x27,#0x80]", "ldur x30,[x30,#7]", "blr x30",
        "mov x15,x29", "ldp x29,x30,[x15],#16", "ret");
    DartObjectGraph.link(p, a(0x5598), root.add(110 * 8L), RefType.READ);
    DartObjectGraph.link(p, a(0x55b0), root.add(114 * 8L), RefType.READ);
    DartObjectGraph.link(p, a(0x5610), root.add(112 * 8L), RefType.READ);
    DartObjectGraph.link(p, a(0x5650), root.add(116 * 8L), RefType.READ);

    var rc12Entries = new AddressSet();
    rc12Entries.add(rc12Caller6.getEntryPoint());
    rc12Entries.add(rc12Caller2.getEntryPoint());
    rc12Entries.add(rc12CallerInst.getEntryPoint());
    require(new ghidart.analysis.DartAbiAnalyzer().added(p, rc12Entries, monitor, log), log.toString());

    require(hasRef(0x55a0, stc6.getEntryPoint(), RefType.CALL_OVERRIDE_UNCONDITIONAL),
        "ARM64 cross-scope VM Subtype6TestCache must install CALL_OVERRIDE_UNCONDITIONAL");
    var stc6Sig = readOverride(a(0x55a0));
    require(stc6Sig != null && "__dart_subtype_cache".equals(stc6Sig.getCallingConventionName())
        && stc6Sig.getArguments().length == 4,
        "ARM64 Subtype6TestCache must recover 4-arg __dart_subtype_cache: " + stc6Sig);
    var instOfSig = readOverride(a(0x55b8));
    require(instOfSig != null && "__dart_instance_of".equals(instOfSig.getCallingConventionName())
        && instOfSig.getArguments().length == 5,
        "ARM64 InstanceOf must recover 5-arg __dart_instance_of: " + instOfSig);
    var stc2Sig = readOverride(a(0x5618));
    require(stc2Sig != null && "__dart_subtype_cache".equals(stc2Sig.getCallingConventionName())
        && stc2Sig.getArguments().length == 2,
        "ARM64 Subtype2TestCache must recover 2-arg __dart_subtype_cache (not 4): " + stc2Sig);
    var instTypeSig = readOverride(a(0x5658));
    require(instTypeSig != null && "__dart_instantiate_type".equals(instTypeSig.getCallingConventionName())
        && instTypeSig.getArguments().length == 3,
        "ARM64 InstantiateType must recover 3-arg __dart_instantiate_type: " + instTypeSig);

    // --- RC-13: Infinite-loop async function calling InitAsync + Await must return word (not noReturn/void) ---
    // InitSuspendableFunctionStub (10 instructions = 40 bytes) at 0x5700; suspend_0 already at 0x2100.
    fn(0x5700, "rc13_init_async",
        "stp x29,x30,[x15,#-16]!", "mov x29,x15",
        "ldr x4,[x27,#0x10]", "str x0,[x15,#-8]!",
        "ldr x30,[x26,#0x200]", "blr x30",
        "mov x15,x29", "ldp x29,x30,[x15],#16",
        "stur x0,[x29,#-8]", "ret");
    var rc13AsyncLoop = fn(0x5740, "rc13_async_infinite_loop",
        "stp x29,x30,[x15,#-16]!", "mov x29,x15", "sub x15,x15,#0x10",
        "stur x22,[x29,#-8]", "bl 0x5700",
        "bl 0x2100", "b 0x5754");
    var rc13PlainLoop = fn(0x5780, "rc13_plain_infinite_loop",
        "stp x29,x30,[x15,#-16]!", "mov x29,x15", "b 0x5788");
    // Simulate a legacy 0.6.2 database where the infinite-loop async function was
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
    require(new ghidart.analysis.DartAbiAnalyzer().added(p, rc13Entries, monitor, log), log.toString());
    require(!rc13AsyncLoop.hasNoReturn(),
        "ARM64 infinite-loop async function with SuspendStub must NOT be marked noReturn");
    require(rc13AsyncLoop.getReturn().getVariableStorage().equals(word),
        "ARM64 infinite-loop async function must recover x0 word Future return: "
            + rc13AsyncLoop.getPrototypeString(false, true));
    require(rc13PlainLoop.hasNoReturn(),
        "ARM64 plain non-async infinite loop must stay noReturn");
    var plainStorage = rc13PlainLoop.getReturn().getVariableStorage();
    require(plainStorage.isVoidStorage() || plainStorage.isUnassignedStorage(),
        "ARM64 plain non-async infinite loop must stay void/unassigned: "
            + rc13PlainLoop.getPrototypeString(false, true));

    // --- RC-14: Stale ANALYSIS __thiscall on class-namespaced Dart setter must heal to __dart ---
    var rc14Class = p.getSymbolTable().createClass(p.getGlobalNamespace(), "rc14_lib_dart", SourceType.ANALYSIS);
    var rc14Setter = fn(0x57c0, "rc14_set_dilation",
        "stp x29,x30,[x15,#-16]!", "mov x29,x15",
        "fadd d0,d0,d0", "str d0,[x26,#0x80]",
        "mov x15,x29", "ldp x29,x30,[x15],#16", "ret");
    rc14Setter.setParentNamespace(rc14Class);
    rc14Setter.setCallingConvention("__thiscall");
    rc14Setter.setReturn(ghidra.program.model.data.VoidDataType.dataType,
        ghidra.program.model.listing.VariableStorage.VOID_STORAGE, SourceType.ANALYSIS);
    var rc14Caller = fn(0x57e0, "rc14_caller",
        "stp x29,x30,[x15,#-16]!", "mov x29,x15",
        "ldr d0,[x27,#0x20]", "bl 0x57c0",
        "mov x15,x29", "ldp x29,x30,[x15],#16", "ret");
    var rc14UserThiscall = fn(0x5800, "rc14_user_thiscall",
        "stp x29,x30,[x15,#-16]!", "mov x29,x15", "str d0,[x26,#0x80]",
        "mov x15,x29", "ldp x29,x30,[x15],#16", "ret");
    rc14UserThiscall.setParentNamespace(rc14Class);
    rc14UserThiscall.setCallingConvention("__thiscall");
    rc14UserThiscall.setSignatureSource(SourceType.USER_DEFINED);
    var rc14Scope = ghidart.analysis.DartAbiAnalyzer.localCallGraph(p, rc14Caller, monitor, log);
    require(rc14Scope.contains(rc14Setter.getEntryPoint()),
        "ARM64 localCallGraph must include stale ANALYSIS __thiscall callee");
    rc14Scope.add(rc14UserThiscall.getEntryPoint());
    require(new ghidart.analysis.DartAbiAnalyzer().added(p, rc14Scope, monitor, log), log.toString());
    require("__dart".equals(rc14Setter.getCallingConventionName())
        && rc14Setter.getParameterCount() == 1
        && rc14Setter.getParameter(0).getDataType() instanceof ghidra.program.model.data.DoubleDataType,
        "ARM64 stale __thiscall double setter must heal to __dart(double): "
            + rc14Setter.getPrototypeString(false, true));
    require("__thiscall".equals(rc14UserThiscall.getCallingConventionName()),
        "ARM64 USER_DEFINED __thiscall must be preserved");

    // --- RC-15: Stub_DoubleToInteger ABI ((double d0) -> word x0) ---
    var rc15Stub = fn(0x5840, "Stub_DoubleToInteger",
        "stp x29,x30,[x15,#-16]!", "mov x29,x15",
        "str d0,[x26,#0x8a0]", "mov x0,#0x2",
        "mov x15,x29", "ldp x29,x30,[x15],#16", "ret");
    Address rc15Code = vmRoot.add(20 * 8L);
    Address rc15Root = vmRoot.add(120 * 8L);
    facts.add(rc15Code, "{\"kind\":\"Code\",\"object\":{\"refId\":20,\"ownerRef\":0}}");
    facts.add(rc15Root, "{\"kind\":\"RootReference\",\"name\":\"stub.DoubleToInteger\",\"value\":20}");
    DartObjectGraph.link(p, rc15Code, rc15Stub.getEntryPoint(), RefType.DATA);
    DartObjectGraph.link(p, rc15Root, rc15Code, RefType.DATA);
    var rc15Caller = fn(0x5880, "rc15_d2i_caller",
        "stp x29,x30,[x15,#-16]!", "mov x29,x15",
        "ldur d0,[x1,#7]", "bl 0x5840",
        "mov x15,x29", "ldp x29,x30,[x15],#16", "ret");
    require(new ghidart.analysis.DartAbiAnalyzer().added(
        p, new AddressSet(rc15Caller.getEntryPoint()), monitor, log), log.toString());
    var rc15Sig = readOverride(a(0x588c));
    require(rc15Sig != null && "__dart_double_to_int".equals(rc15Sig.getCallingConventionName())
        && rc15Sig.getArguments().length == 1
        && rc15Sig.getArguments()[0].getDataType() instanceof ghidra.program.model.data.DoubleDataType,
        "ARM64 Stub_DoubleToInteger must recover __dart_double_to_int(double): " + rc15Sig);

    // --- RC-16: Inline TypeTestingStub calls (Form A static pool Type + Form B dynamic TypeParam) ---
    var rc16Tts = fn(0x58c0, "TypeTestingStub_Rc16", "ret");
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
    // Form A: ldr x8, [PP, #0x90]; ldur x9, [x8, #7]; ldr x3, [PP, #0x98]; blr x9
    var rc16Static = fn(0x58e0, "rc16_static_tts",
        "stp x29,x30,[x15,#-16]!", "mov x29,x15",
        "mov x0,x1", "ldr x8,[x27,#0x90]", "ldur x9,[x8,#7]", "ldr x3,[x27,#0x98]", "blr x9",
        "mov x15,x29", "ldp x29,x30,[x15],#16", "ret");
    DartObjectGraph.link(p, a(0x58ec), rc16Slot, RefType.READ);
    DartObjectGraph.link(p, a(0x58f4), rc16Cache, RefType.READ);
    // Form B: ldur x4, [x2, #0x27]; ldr x8, [PP, #0x90]; ldur x9, [x4, #7]; ldr x3, [PP, #0x98]; blr x9
    var rc16Dynamic = fn(0x5920, "rc16_dynamic_tts",
        "stp x29,x30,[x15,#-16]!", "mov x29,x15",
        "mov x0,x1", "ldur x4,[x2,#0x27]", "ldr x8,[x27,#0x90]", "ldur x9,[x4,#7]", "ldr x3,[x27,#0x98]", "blr x9",
        "mov x15,x29", "ldp x29,x30,[x15],#16", "ret");
    DartObjectGraph.link(p, a(0x5930), rc16Slot, RefType.READ);
    DartObjectGraph.link(p, a(0x5938), rc16Cache, RefType.READ);
    var rc16Entries = new AddressSet();
    rc16Entries.add(rc16Static.getEntryPoint());
    rc16Entries.add(rc16Dynamic.getEntryPoint());
    require(new ghidart.analysis.DartAbiAnalyzer().added(p, rc16Entries, monitor, log), log.toString());
    require(hasRef(0x58f8, rc16Tts.getEntryPoint(), RefType.CALL_OVERRIDE_UNCONDITIONAL),
        "ARM64 static inline TTS must install CALL_OVERRIDE_UNCONDITIONAL to TypeTestingStub");
    var rc16DynSig = readOverride(a(0x593c));
    require(rc16DynSig != null && "__dart_type_test".equals(rc16DynSig.getCallingConventionName())
        && rc16DynSig.getArguments().length == 2,
        "ARM64 dynamic inline TTS must recover 2-arg __dart_type_test(instance, dst_type): " + rc16DynSig);

    // --- RC-17: Pass-through register GDT argument recovery (positive + spilled counterexample) ---
    var rc17Wrap = fn(0x5960, "rc17_gdt_passthrough",
        "stp x29,x30,[x15,#-16]!", "mov x29,x15",
        "ldur x0,[x1,#7]", "ldur x1,[x0,#-1]", "ubfx x1,x1,#12,#20",
        "mov x16,x0", "mov x0,x1", "mov x1,x16",
        "sub x30,x0,#0x10", "ldr x30,[x21,x30,LSL #3]", "blr x30",
        "mov x15,x29", "ldp x29,x30,[x15],#16", "ret");
    var rc17Caller = fn(0x59b0, "rc17_caller",
        "stp x29,x30,[x15,#-16]!", "mov x29,x15",
        "mov x2,#0x2a", "bl 0x5960",
        "mov x15,x29", "ldp x29,x30,[x15],#16", "ret");
    // Counterexample: x2 is read/spilled before GDT call, so must NOT be treated as pass-through GDT arg.
    var rc17Spilled = fn(0x59e0, "rc17_gdt_spilled_x2",
        "stp x29,x30,[x15,#-16]!", "mov x29,x15", "sub x15,x15,#0x10",
        "stur x2,[x29,#-8]",
        "ldur x0,[x1,#7]", "ldur x1,[x0,#-1]", "ubfx x1,x1,#12,#20",
        "mov x16,x0", "mov x0,x1", "mov x1,x16",
        "sub x30,x0,#0x10", "ldr x30,[x21,x30,LSL #3]", "blr x30",
        "ldur x0,[x29,#-8]",
        "mov x15,x29", "ldp x29,x30,[x15],#16", "ret");
    var rc17SpillCaller = fn(0x5a40, "rc17_spill_caller",
        "stp x29,x30,[x15,#-16]!", "mov x29,x15",
        "mov x2,#0x2a", "bl 0x59e0",
        "mov x15,x29", "ldp x29,x30,[x15],#16", "ret");
    var rc17Entries = new AddressSet();
    rc17Entries.add(rc17Wrap.getEntryPoint());
    rc17Entries.add(rc17Caller.getEntryPoint());
    rc17Entries.add(rc17Spilled.getEntryPoint());
    rc17Entries.add(rc17SpillCaller.getEntryPoint());
    require(new ghidart.analysis.DartAbiAnalyzer().added(p, rc17Entries, monitor, log), log.toString());
    require(rc17Wrap.getParameterCount() == 2,
        "ARM64 pass-through GDT wrapper must recover 2 params (receiver + forwarded x2): "
            + rc17Wrap.getPrototypeString(false, true));
    var rc17SpillSig = readOverride(a(0x5a10));
    require(rc17SpillSig != null && rc17SpillSig.getArguments().length == 1,
        "ARM64 spilled x2 before GDT call must stay 1-arg (not pass-through): " + rc17SpillSig);

    // --- RC-18: Stale ANALYSIS VOID async Future<Never> callee must re-enter localCallGraph ---
    var rc18ExitApp = fn(0x5a60, "rc18_exit_app",
        "stp x29,x30,[x15,#-16]!", "mov x29,x15", "sub x15,x15,#0x10",
        "stur x22,[x29,#-8]", "bl 0x5700", "bl 0x2100", "brk #0");
    rc18ExitApp.setReturn(ghidra.program.model.data.VoidDataType.dataType,
        ghidra.program.model.listing.VariableStorage.VOID_STORAGE, SourceType.ANALYSIS);
    var rc18Caller = fn(0x5a90, "rc18_caller",
        "stp x29,x30,[x15,#-16]!", "mov x29,x15", "bl 0x5a60",
        "mov x15,x29", "ldp x29,x30,[x15],#16", "ret");
    var rc18Scope = ghidart.analysis.DartAbiAnalyzer.localCallGraph(p, rc18Caller, monitor, log);
    require(rc18Scope.contains(rc18ExitApp.getEntryPoint()),
        "ARM64 localCallGraph must include stale ANALYSIS VOID async callee");
    require(new ghidart.analysis.DartAbiAnalyzer().added(p, rc18Scope, monitor, log), log.toString());
    require(!rc18ExitApp.hasNoReturn() && rc18ExitApp.getReturn().getVariableStorage().equals(word),
        "ARM64 async Future<Never> callee must recover x0 word return: "
            + rc18ExitApp.getPrototypeString(false, true));

    // --- RC-19: Virtual tail-calling override inherits word from sibling whose x0 is read locally ---
    var rc19Alloc = fn(0x5ac0, "rc19_alloc_stub", "mov x0,#0x11", "ret");
    rc19Alloc.setReturn(ghidra.program.model.data.Undefined8DataType.dataType, word, SourceType.ANALYSIS);
    rc19Alloc.setSignatureSource(SourceType.DEFAULT);
    // Sibling build() allocates via rc19Alloc, initializes field via [x0, #7] (consuming x0 locally!), returns x0.
    var rc19SibAlloc = fn(0x5ae0, "rc19_sib_alloc_build",
        "stp x29,x30,[x15,#-16]!", "mov x29,x15",
        "bl 0x5ac0", "stur x1,[x0,#7]",
        "mov x15,x29", "ldp x29,x30,[x15],#16", "ret");
    // Tail-calling build() invokes indirect closure blr x2 with no direct callers.
    var rc19TailBuild = fn(0x5b10, "rc19_tail_build",
        "stp x29,x30,[x15,#-16]!", "mov x29,x15",
        "ldur x2,[x1,#0xf]", "blr x2",
        "mov x15,x29", "ldp x29,x30,[x15],#16", "ret");
    // Negative counterexample: void sibling writes a field without returning x0; tail override stays void.
    var rc19VoidSib = fn(0x5b40, "rc19_void_sib",
        "stp x29,x30,[x15,#-16]!", "mov x29,x15",
        "stur x1,[x2,#7]",
        "mov x15,x29", "ldp x29,x30,[x15],#16", "ret");
    var rc19VoidTail = fn(0x5b70, "rc19_void_tail",
        "stp x29,x30,[x15,#-16]!", "mov x29,x15",
        "ldur x2,[x1,#0xf]", "blr x2",
        "mov x15,x29", "ldp x29,x30,[x15],#16", "ret");
    // Class hierarchy: Object(130) <- BaseWidget(132, superType 131) <- Sib(134, cid=910) & Tail(135, cid=911),
    // plus BaseVoid(136) <- VoidSib(137, cid=912) & VoidTail(138, cid=913).
    facts.add(root.add(130 * 8L), "{\"kind\":\"Class\",\"object\":{\"refId\":130,\"classId\":1,\"superTypeRefId\":1}}");
    facts.add(root.add(131 * 8L), "{\"type\":{\"refId\":131,\"cid\":49},\"typeClassRef\":130}");
    facts.add(root.add(132 * 8L), "{\"kind\":\"Class\",\"object\":{\"refId\":132,\"classId\":900,\"superTypeRefId\":131}}");
    facts.add(root.add(133 * 8L), "{\"type\":{\"refId\":133,\"cid\":49},\"typeClassRef\":132}");
    facts.add(root.add(134 * 8L), "{\"kind\":\"Class\",\"object\":{\"refId\":134,\"classId\":910,\"superTypeRefId\":133}}");
    facts.add(root.add(135 * 8L), "{\"kind\":\"Class\",\"object\":{\"refId\":135,\"classId\":911,\"superTypeRefId\":133}}");
    facts.add(root.add(136 * 8L), "{\"kind\":\"Class\",\"object\":{\"refId\":136,\"classId\":912,\"superTypeRefId\":133}}");
    facts.add(root.add(137 * 8L), "{\"kind\":\"Class\",\"object\":{\"refId\":137,\"classId\":913,\"superTypeRefId\":133}}");
    facts.add(root.add(138 * 8L), "{\"kind\":\"String\"}"); // "build"
    facts.add(root.add(139 * 8L), "{\"kind\":\"String\"}"); // "notify"
    long[][] rc19Methods = {
        {140, 134, 138, 1910, 0x5ae0}, {141, 135, 138, 1911, 0x5b10},
        {142, 136, 139, 2912, 0x5b40}, {143, 137, 139, 2913, 0x5b70},
    };
    for (int i = 0; i < rc19Methods.length; i++) {
      long fnRef = rc19Methods[i][0], clsRef = rc19Methods[i][1], nameRef = rc19Methods[i][2],
          slot = rc19Methods[i][3], codeOff = rc19Methods[i][4];
      long dciRef = 150 + i;
      facts.add(root.add(fnRef * 8L), "{\"kind\":\"Function\",\"functionInfo\":{\"refId\":" + fnRef
          + ",\"ownerRefId\":" + clsRef + ",\"nameRefId\":" + nameRef
          + ",\"signatureRefId\":1,\"isStatic\":false,\"hasThis\":true,\"role\":\"RegularFunction\"}}");
      DartObjectGraph.link(p, root.add(fnRef * 8L), a(codeOff), RefType.DATA);
      DartObjectGraph.link(p, root.add(fnRef * 8L), root.add(clsRef * 8L), RefType.DATA);
      DartObjectGraph.link(p, root.add(fnRef * 8L), root.add(nameRef * 8L), RefType.DATA);
      facts.add(root.add(dciRef * 8L), "{\"kind\":\"DispatchCodeIndex\",\"index\":" + slot
          + ",\"name\":\"dispatch[" + slot + "]\",\"target\":\"" + a(codeOff) + "\"}");
      DartObjectGraph.link(p, root.add(dciRef * 8L), a(codeOff), RefType.DATA);
    }
    var rc19Entries = new AddressSet();
    rc19Entries.add(rc19TailBuild.getEntryPoint());
    rc19Entries.add(rc19VoidTail.getEntryPoint());
    require(new ghidart.analysis.DartAbiAnalyzer().added(p, rc19Entries, monitor, log), log.toString());
    require(rc19TailBuild.getReturn().getVariableStorage().equals(word),
        "ARM64 virtual tail override must inherit x0 word from locally-reading alloc sibling: "
            + rc19TailBuild.getPrototypeString(false, true));
    var rc19VoidStorage = rc19VoidTail.getReturn().getVariableStorage();
    require(rc19VoidStorage.isVoidStorage() || rc19VoidStorage.isUnassignedStorage(),
        "ARM64 virtual tail override with void NULL-returning sibling must stay void: "
            + rc19VoidTail.getPrototypeString(false, true));

    // --- Round 1 (0.6.3): Floating-point return recovery, sentinel-checked virtual return,
    //     and sibling return conflict rejection ---
    var fpStorage = DartTarget.resultStorage(p, ghidra.program.model.data.DoubleDataType.dataType);
    // 0x5ba0: cmp x1,x22; b.ne 0x5bb0; eor v0.16B,v0.16B,v0.16B; b 0x5bb8;
    //         ldur d1,[x1,#7]; mov v0.16B,v1.16B; ret
    var fpCallee = fn(0x5ba0, "r1_fp_callee",
        "cmp x1,x22", "b.ne 0x5bb0",
        "eor v0.16B,v0.16B,v0.16B", "b 0x5bb8",
        "ldur d1,[x1,#7]", "mov v0.16B,v1.16B", "ret");
    // Caller consumes d0 via fmul d2, d0, d1
    var fpCaller = fn(0x5bc8, "r1_fp_caller",
        "stp x29,x30,[x15,#-16]!", "mov x29,x15",
        "bl 0x5ba0", "fmul d2,d0,d1", "fmov d0,d2",
        "mov x15,x29", "ldp x29,x30,[x15],#16", "ret");
    // Standalone analysis of fpCallee alone (caller NOT in scope) must recover double in d0.
    require(new ghidart.analysis.DartAbiAnalyzer().added(p,
        new AddressSet(fpCallee.getEntryPoint()), monitor, log), log.toString());
    require(fpCallee.getReturn().getVariableStorage().equals(fpStorage)
        && fpCallee.getReturnType() instanceof ghidra.program.model.data.DoubleDataType,
        "ARM64 NEON-zeroed double callee must recover double return standalone: "
            + fpCallee.getPrototypeString(false, true));
    // Re-analysis from a stale automatic VOID_STORAGE must also recover double in d0.
    fpCallee.setReturn(ghidra.program.model.data.VoidDataType.dataType,
        ghidra.program.model.listing.VariableStorage.VOID_STORAGE, SourceType.ANALYSIS);
    require(new ghidart.analysis.DartAbiAnalyzer().added(p,
        new AddressSet(fpCallee.getEntryPoint()), monitor, log), log.toString());
    require(fpCallee.getReturn().getVariableStorage().equals(fpStorage)
        && fpCallee.getReturnType() instanceof ghidra.program.model.data.DoubleDataType,
        "ARM64 double callee must recover double return even from stale automatic void: "
            + fpCallee.getPrototypeString(false, true));

    // Sentinel-checked virtual return: x0 loaded from [x1,#0x47], compared against THR->sentinel,
    // branches to no-return error stub on match, else ret. No direct callers; sibling returns x0.
    var lateErr = fn(0x5c00, "r1_late_err", "brk #0");
    lateErr.setNoReturn(true);
    var sentinelReduce = fn(0x5c10, "r1_sentinel_reduce",
        "stp x29,x30,[x15,#-16]!", "mov x29,x15",
        "ldur x0,[x1,#0x47]", "ldr x16,[x26,#0x88]", "cmp x0,x16", "b.eq 0x5c34",
        "mov x15,x29", "ldp x29,x30,[x15],#16", "ret",
        "bl 0x5c00");
    // Conflicting sibling group: one sibling returns x0, another returns double in d0 -> must reject!
    var conflictFpSib = fn(0x5c40, "r1_conflict_fp_sib",
        "ldur d0,[x1,#7]", "ret");
    conflictFpSib.setReturn(ghidra.program.model.data.DoubleDataType.dataType, fpStorage, SourceType.ANALYSIS);
    var conflictWordSib = fn(0x5c50, "r1_conflict_word_sib",
        "ldur x0,[x1,#7]", "ret");
    conflictWordSib.setReturn(ghidra.program.model.data.UnsignedLongLongDataType.dataType, word, SourceType.ANALYSIS);
    var conflictTarget = fn(0x5c60, "r1_conflict_target",
        "stp x29,x30,[x15,#-16]!", "mov x29,x15",
        "ldur x2,[x1,#0xf]", "blr x2",
        "mov x15,x29", "ldp x29,x30,[x15],#16", "ret");
    // Wire sentinelReduce into the same RC-19 BaseWidget::build selector (cid=914, slot=1914)
    facts.add(root.add(160 * 8L), "{\"kind\":\"Class\",\"object\":{\"refId\":160,\"classId\":914,\"superTypeRefId\":133}}");
    // Wire conflict classes (cid=915,916,917, name=164, selector=3000)
    facts.add(root.add(161 * 8L), "{\"kind\":\"Class\",\"object\":{\"refId\":161,\"classId\":915,\"superTypeRefId\":133}}");
    facts.add(root.add(162 * 8L), "{\"kind\":\"Class\",\"object\":{\"refId\":162,\"classId\":916,\"superTypeRefId\":133}}");
    facts.add(root.add(163 * 8L), "{\"kind\":\"Class\",\"object\":{\"refId\":163,\"classId\":917,\"superTypeRefId\":133}}");
    facts.add(root.add(164 * 8L), "{\"kind\":\"String\"}"); // "conflictOp"
    long[][] r1Methods = {
        {170, 160, 138, 1914, 0x5c10},
        {171, 161, 164, 3915, 0x5c40},
        {172, 162, 164, 3916, 0x5c50},
        {173, 163, 164, 3917, 0x5c60},
    };
    for (int i = 0; i < r1Methods.length; i++) {
      long fnRef = r1Methods[i][0], clsRef = r1Methods[i][1], nameRef = r1Methods[i][2],
          slot = r1Methods[i][3], codeOff = r1Methods[i][4];
      long dciRef = 180 + i;
      facts.add(root.add(fnRef * 8L), "{\"kind\":\"Function\",\"functionInfo\":{\"refId\":" + fnRef
          + ",\"ownerRefId\":" + clsRef + ",\"nameRefId\":" + nameRef
          + ",\"signatureRefId\":1,\"isStatic\":false,\"hasThis\":true,\"role\":\"RegularFunction\"}}");
      DartObjectGraph.link(p, root.add(fnRef * 8L), a(codeOff), RefType.DATA);
      DartObjectGraph.link(p, root.add(fnRef * 8L), root.add(clsRef * 8L), RefType.DATA);
      DartObjectGraph.link(p, root.add(fnRef * 8L), root.add(nameRef * 8L), RefType.DATA);
      facts.add(root.add(dciRef * 8L), "{\"kind\":\"DispatchCodeIndex\",\"index\":" + slot
          + ",\"name\":\"dispatch[" + slot + "]\",\"target\":\"" + a(codeOff) + "\"}");
      DartObjectGraph.link(p, root.add(dciRef * 8L), a(codeOff), RefType.DATA);
    }
    var r1Entries = new AddressSet();
    r1Entries.add(sentinelReduce.getEntryPoint());
    r1Entries.add(conflictTarget.getEntryPoint());
    require(new ghidart.analysis.DartAbiAnalyzer().added(p, r1Entries, monitor, log), log.toString());
    require(sentinelReduce.getReturn().getVariableStorage().equals(word),
        "ARM64 sentinel-checked virtual return must recover x0 word: "
            + sentinelReduce.getPrototypeString(false, true));
    var conflictStorage = conflictTarget.getReturn().getVariableStorage();
    require(conflictStorage.isVoidStorage() || conflictStorage.isUnassignedStorage(),
        "ARM64 conflicting sibling return contracts (word vs double) must abort propagation: "
            + conflictTarget.getPrototypeString(false, true));

    // --- Round 3 (0.6.3): Dart AOT IndirectGotoInstr Int32 TypedData switch jump table ---
    // Table bytes at 0x5d80: 3 signed int32 offsets from 0x5cc0 -> 0x5ce0 (+0x20), 0x5ce8 (+0x28), 0x5cf0 (+0x30)
    p.getMemory().setInt(a(0x5d80), 0x20);
    p.getMemory().setInt(a(0x5d84), 0x28);
    p.getMemory().setInt(a(0x5d88), 0x30);
    // Function at 0x5cc0: ldr x1,[x27,#0x40]; add x16,x1,x0,LSL #1; ldursw x1,[x16,#0x17];
    //                     adr x2,0x5cc0; add x2,x2,x1; br x2
    // Case blocks at 0x5ce0, 0x5ce8, 0x5cf0 (initially undecoded / outside function body!)
    Assemblers.getAssembler(p).assemble(a(0x5cc0),
        "ldr x1,[x27,#0x40]", "add x16,x1,x0,LSL #1", "ldursw x1,[x16,#0x17]",
        "adr x2,0x5cc0", "add x2,x2,x1", "br x2");
    Assemblers.getAssembler(p).assemble(a(0x5ce0), "mov x0,#0x10", "ret");
    Assemblers.getAssembler(p).assemble(a(0x5ce8), "mov x0,#0x20", "ret");
    Assemblers.getAssembler(p).assemble(a(0x5cf0), "mov x0,#0x30", "ret");
    // Unreachable L2 exception-handler block at 0x5d04..0x5d07 attached to swFn BEFORE switch recovery:
    // switch body expansion MUST preserve it (never drop unreachable catch blocks!).
    Assemblers.getAssembler(p).assemble(a(0x5d04), "ret");
    p.getListing().clearCodeUnits(a(0x5ce0), a(0x5cf7), false, monitor);
    var swInitBody = new AddressSet(a(0x5cc0), a(0x5cd7));
    swInitBody.add(a(0x5d04), a(0x5d07));
    var swFn = p.getFunctionManager().createFunction("r3_typeddata_switch", a(0x5cc0),
        swInitBody, SourceType.ANALYSIS);
    swFn.addTag(ghidart.analysis.DartFunctionAnalyzer.INCOMPLETE_TAG);
    // Register TypedData CID range in isolate.cids (int8=112, stride=4 -> Int32Array=132, Uint32Array=136, Float32Array=148)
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
    DartObjectGraph.link(p, tdRec, a(0x5d80), RefType.DATA);
    facts.add(tdSlot, "{\"poolRef\":1,\"index\":8,\"bits\":17,\"kind\":\"TAGGED\","
        + "\"refId\":190,\"imm\":0,\"stableTaggedBits\":17,\"patchable\":false}");
    DartObjectGraph.link(p, tdSlot, tdRec, RefType.DATA);
    DartObjectGraph.link(p, a(0x5cc0), tdSlot, RefType.READ);
    // Negative counterexample 1: Float32List (cid=148, elemSize=4) must NOT be treated as Int32 jump table.
    var badSwFn = fn(0x5d10, "r3_bad_float32_switch",
        "ldr x1,[x27,#0x48]", "add x16,x1,x0,LSL #1", "ldursw x1,[x16,#0x17]",
        "adr x2,0x5d10", "add x2,x2,x1", "br x2");
    Address badTdRec = root.add(192 * 8L);
    Address badTdSlot = root.add(193 * 8L);
    facts.add(badTdRec, "{\"serialized\":{\"refId\":192,\"cid\":148,\"references\":[],"
        + "\"scalars\":[3,4,-1],\"dataOffset\":0,\"dataLength\":12}}");
    DartObjectGraph.link(p, badTdRec, a(0x5d80), RefType.DATA);
    facts.add(badTdSlot, "{\"poolRef\":1,\"index\":9,\"bits\":17,\"kind\":\"TAGGED\","
        + "\"refId\":192,\"imm\":0,\"stableTaggedBits\":17,\"patchable\":false}");
    DartObjectGraph.link(p, badTdSlot, badTdRec, RefType.DATA);
    DartObjectGraph.link(p, a(0x5d10), badTdSlot, RefType.READ);
    // Negative counterexample 2: Uint32List (cid=136, elemSize=4) must NOT be treated as Int32 jump table.
    var badUint32SwFn = fn(0x5d40, "r3_bad_uint32_switch",
        "ldr x1,[x27,#0x48]", "add x16,x1,x0,LSL #1", "ldursw x1,[x16,#0x17]",
        "adr x2,0x5d40", "add x2,x2,x1", "br x2");
    Address badU32Rec = root.add(194 * 8L);
    Address badU32Slot = root.add(197 * 8L);
    facts.add(badU32Rec, "{\"serialized\":{\"refId\":194,\"cid\":136,\"references\":[],"
        + "\"scalars\":[3,4,-1],\"dataOffset\":0,\"dataLength\":12}}");
    DartObjectGraph.link(p, badU32Rec, a(0x5d80), RefType.DATA);
    facts.add(badU32Slot, "{\"poolRef\":1,\"index\":11,\"bits\":17,\"kind\":\"TAGGED\","
        + "\"refId\":194,\"imm\":0,\"stableTaggedBits\":17,\"patchable\":false}");
    DartObjectGraph.link(p, badU32Slot, badU32Rec, RefType.DATA);
    DartObjectGraph.link(p, a(0x5d40), badU32Slot, RefType.READ);
    var r3Set = new AddressSet();
    r3Set.add(swFn.getEntryPoint());
    r3Set.add(badSwFn.getEntryPoint());
    r3Set.add(badUint32SwFn.getEntryPoint());
    require(new ghidart.analysis.DartAbiAnalyzer().added(p, r3Set, monitor, log), log.toString());
    require(!swFn.getTags().stream().anyMatch(t -> t.getName().equals(ghidart.analysis.DartFunctionAnalyzer.INCOMPLETE_TAG)),
        "ARM64 TypedData switch recovery must clear incomplete tag");
    require(p.getListing().getInstructionAt(a(0x5cd4)).getFlows().length == 3,
        "ARM64 TypedData switch must install all 3 COMPUTED_JUMP flows");
    require(swFn.getBody().contains(a(0x5d04)),
        "ARM64 TypedData switch body expansion must preserve pre-existing unreachable exception-handler block");
    require(p.getListing().getInstructionAt(a(0x5d24)).getFlows().length == 0,
        "ARM64 Float32List (cid=148, elemSize=4) must NOT install switch flows");
    require(p.getListing().getInstructionAt(a(0x5d54)).getFlows().length == 0,
        "ARM64 Uint32List (cid=136, elemSize=4) must NOT install switch flows");
    var r3Dc = new ghidra.app.decompiler.DecompInterface();
    try {
      require(r3Dc.openProgram(p), r3Dc.getLastMessage());
      String swC = r3Dc.decompileFunction(swFn, 20, monitor).getDecompiledFunction().getC();
      require(swC.contains("switch(") && swC.contains("0x10") && swC.contains("0x20") && swC.contains("0x30")
          && !swC.contains("Could not recover jumptable"),
          "ARM64 TypedData switch must decompile all 3 cases without warning:\n" + swC);
    } finally {
      r3Dc.dispose();
    }

    // --- Round 4 (0.6.3): Code-call override revocation, non-owned preservation, BB guard,
    //     and SwitchableCall PRE comment ownership ---
    var r4Target = fn(0x5da0, "r4_code_target", "mov x0,#1", "ret");
    // Caller with PP Code load -> ldur x9,[x1,#7] -> blr x9
    var r4Caller = fn(0x5db0, "r4_code_caller",
        "stp x29,x30,[x15,#-16]!", "mov x29,x15",
        "ldr x1,[x27,#0x50]", "ldur x9,[x1,#7]", "blr x9",
        "mov x15,x29", "ldp x29,x30,[x15],#16", "ret");
    // Caller with a branch landing BETWEEN ldr x1,[x27,#0x50] and ldur x9,[x1,#7] -> must NOT override!
    var r4Merged = fn(0x5de0, "r4_merged_caller",
        "cbz x2,0x5dec", "ldr x1,[x27,#0x50]", "b 0x5dec",
        "ldur x9,[x1,#7]", "blr x9", "ret");
    Address r4CodeObj = root.add(195 * 8L);
    Address r4CodeSlot = root.add(196 * 8L);
    facts.add(r4CodeObj, "{\"kind\":\"Code\"}");
    DartObjectGraph.link(p, r4CodeObj, r4Target.getEntryPoint(), RefType.DATA);
    facts.add(r4CodeSlot, "{\"kind\":\"TAGGED\",\"patchable\":false,\"poolRef\":1,\"index\":10,\"refId\":195}");
    DartObjectGraph.link(p, r4CodeSlot, r4CodeObj, RefType.DATA);
    DartObjectGraph.link(p, a(0x5db8), r4CodeSlot, RefType.READ);
    DartObjectGraph.link(p, a(0x5de4), r4CodeSlot, RefType.READ);
    var r4Set = new AddressSet();
    r4Set.add(r4Caller.getEntryPoint());
    r4Set.add(r4Merged.getEntryPoint());
    require(new ghidart.analysis.DartAbiAnalyzer().added(p, r4Set, monitor, log), log.toString());
    require(hasRef(0x5dc0, r4Target.getEntryPoint(), RefType.CALL_OVERRIDE_UNCONDITIONAL),
        "Round 4: proved PP Code +7 indirect call must install CALL_OVERRIDE_UNCONDITIONAL");
    require(!hasRef(0x5df0, r4Target.getEntryPoint(), RefType.CALL_OVERRIDE_UNCONDITIONAL),
        "Round 4: indirect call across basic-block merge must NOT install CALL_OVERRIDE_UNCONDITIONAL");
    // Remove PP evidence -> re-analysis must revoke our owned CALL_OVERRIDE_UNCONDITIONAL!
    facts.add(r4CodeSlot, "{\"kind\":\"TAGGED\",\"patchable\":true,\"poolRef\":1,\"index\":10,\"refId\":195}");
    require(new ghidart.analysis.DartAbiAnalyzer().added(p, new AddressSet(r4Caller.getEntryPoint()), monitor, log),
        log.toString());
    require(!hasRef(0x5dc0, r4Target.getEntryPoint(), RefType.CALL_OVERRIDE_UNCONDITIONAL),
        "Round 4: stale plugin-owned CALL_OVERRIDE_UNCONDITIONAL must be revoked when evidence disappears");
    // Non-owned ANALYSIS CALL_OVERRIDE_UNCONDITIONAL must NOT be hijacked when evidence is
    // present, nor deleted when evidence later disappears!
    p.getReferenceManager().addMemoryReference(a(0x5dc0), r4Target.getEntryPoint(),
        RefType.CALL_OVERRIDE_UNCONDITIONAL, SourceType.ANALYSIS, -1);
    // Restore PP evidence while the non-owned override already exists:
    facts.add(r4CodeSlot, "{\"kind\":\"TAGGED\",\"patchable\":false,\"poolRef\":1,\"index\":10,\"refId\":195}");
    require(new ghidart.analysis.DartAbiAnalyzer().added(p, new AddressSet(r4Caller.getEntryPoint()), monitor, log),
        log.toString());
    // Now remove PP evidence again: the pre-existing non-owned override MUST survive!
    facts.add(r4CodeSlot, "{\"kind\":\"TAGGED\",\"patchable\":true,\"poolRef\":1,\"index\":10,\"refId\":195}");
    require(new ghidart.analysis.DartAbiAnalyzer().added(p, new AddressSet(r4Caller.getEntryPoint()), monitor, log),
        log.toString());
    require(hasRef(0x5dc0, r4Target.getEntryPoint(), RefType.CALL_OVERRIDE_UNCONDITIONAL),
        "Round 4: pre-existing non-owned ANALYSIS CALL_OVERRIDE_UNCONDITIONAL must never be hijacked or revoked");
    // Multi-instruction (>5 intervening instructions) PP Code +7 indirect call must also be
    // proved and retained by the unified forward P-code evaluator!
    var r4LongCaller = fn(0x5e30, "r4_long_code_caller",
        "stp x29,x30,[x15,#-16]!", "mov x29,x15",
        "ldr x1,[x27,#0x50]",
        "mov x2,#1", "mov x3,#2", "mov x4,#3", "mov x5,#4", "mov x6,#5", "mov x7,#6",
        "ldur x9,[x1,#7]", "blr x9",
        "mov x15,x29", "ldp x29,x30,[x15],#16", "ret");
    facts.add(r4CodeSlot, "{\"kind\":\"TAGGED\",\"patchable\":false,\"poolRef\":1,\"index\":10,\"refId\":195}");
    DartObjectGraph.link(p, a(0x5e38), r4CodeSlot, RefType.READ);
    require(new ghidart.analysis.DartAbiAnalyzer().added(p, new AddressSet(r4LongCaller.getEntryPoint()), monitor, log),
        log.toString());
    require(hasRef(0x5e58, r4Target.getEntryPoint(), RefType.CALL_OVERRIDE_UNCONDITIONAL),
        "Round 4: multi-instruction (>5 steps) PP Code +7 indirect call must be proved by unified forward evaluator");
    // User-edited PRE comment starting with "SwitchableCall: " must be preserved on re-analysis!
    p.getListing().setComment(a(0x5dc0), ghidra.program.model.listing.CommentType.PRE,
        "SwitchableCall: dyn:foo // user note");
    require(new ghidart.analysis.DartAbiAnalyzer().added(p, new AddressSet(r4Caller.getEntryPoint()), monitor, log),
        log.toString());
    require("SwitchableCall: dyn:foo // user note".equals(
        p.getListing().getComment(ghidra.program.model.listing.CommentType.PRE, a(0x5dc0))),
        "Round 4: user-edited SwitchableCall PRE comment must never be deleted or overwritten");

    // --- Round 5 (0.6.3): ARM64 C-frame alignment safety (reject observed aligned SP) ---
    var r5AlignedObs = fn(0x5e00, "r5_arm64_aligned_sp_observed",
        "stp x29,x30,[x15,#-16]!", "mov x29,x15", "and x15,x15,#-0x10",
        "mov sp,x15", "str x0,[sp]", "blr x9",
        "mov sp,x19", "mov x15,x29", "ldp x29,x30,[x15],#16", "ret");
    require(!ghidart.analysis.DartLeafCalls.isProvedAlign(p, a(0x5e08)),
        "ARM64 C-frame align must be rejected when aligned SP is observed via `str x0, [sp]`");
  }

  private ghidra.program.model.listing.FunctionSignature readOverride(Address site) {
    ghidra.program.model.listing.FunctionSignature found = null;
    for (var symbol : p.getSymbolTable().getSymbols(site)) {
      var override = ghidra.program.model.pcode.HighFunctionDBUtil.readOverride(symbol);
      if (override != null && override.getDataType() instanceof ghidra.program.model.listing.FunctionSignature sig) {
        require(found == null, "duplicate override at " + site);
        found = sig;
      }
    }
    return found;
  }

  // Only a bounded instruction image is available. Its header and adjacent
  // native code must stay outside the machine-code recovery pass.
  private void verifyFallback() throws Exception {
    var header = a(0x3000);
    p.getMemory().setLong(header, 0x80);
    p.getSymbolTable().createLabel(header, "kDartIsolateSnapshotInstructions", SourceType.IMPORTED);
    for (long start : new long[] {0x3020, 0x3080}) {
      Assemblers.getAssembler(p).assemble(a(start), "stp x29,x30,[x15,#-16]!", "mov x29,x15",
          "mov x0,x1", "ldp x29,x30,[x15],#16", "ret");
    }
    p.getListing().clearCodeUnits(header, a(0x30ff), false, monitor);
    var log = new MessageLog();
    require(ghidart.analysis.DartStartupAnalyzer.analyzeProgram(p, monitor, log), log.toString());
    require("L1".equals(ghidart.analysis.DartStartupAnalyzer.status(p)), "missing L1 status");
    require(p.getFunctionManager().getFunctionAt(a(0x3020)) != null, "missing managed entry");
    require(p.getListing().getInstructionAt(a(0x3080)) == null, "crossed image end");
  }

  private Function fn(long offset, String name, String... lines) throws Exception {
    Assemblers.getAssembler(p).assemble(a(offset), lines);
    return p.getFunctionManager().createFunction(name, a(offset),
        new AddressSet(a(offset), a(offset + lines.length * 4 - 1)), SourceType.ANALYSIS);
  }
  private void runValues(AddressSet selected) throws Exception {
    var analyzer = new DartValueAnalyzer();
    var options = new ToolOptions("task");
    analyzer.registerOptions(options, p);
    options.setBoolean("Recover ABI before value analysis", false);
    analyzer.optionsChanged(options, p);
    var log = new MessageLog();
    require(analyzer.added(p, selected, monitor, log), log.toString());
    println(log.toString());
  }
  private boolean hasRef(long from, Address to, RefType type) {
    for (var ref : p.getReferenceManager().getReferencesFrom(a(from)))
      if (ref.getToAddress().equals(to) && ref.getReferenceType().equals(type))
        return true;
    return false;
  }
  private void require(boolean result, String message) {
    if (!result)
      throw new AssertionError(message);
  }
}
