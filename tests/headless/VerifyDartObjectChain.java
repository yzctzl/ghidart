import ghidart.analysis.DartAbiAnalyzer;
import ghidart.analysis.DartValueAnalyzer;
import ghidart.snapshot.DartObjectGraph;
import ghidart.target.DartTarget;
import ghidra.program.model.data.DoubleDataType;
import ghidra.program.model.data.Undefined;
import ghidra.program.model.listing.VariableStorage;
import ghidra.app.plugin.assembler.Assemblers;
import ghidra.app.script.GhidraScript;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.lang.CompilerSpecID;
import ghidra.program.model.lang.LanguageID;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.SourceType;
import java.util.ArrayList;
import java.util.List;

public class VerifyDartObjectChain extends GhidraScript {
  ProgramDB p;
  Address a(long n) {
    return p.getAddressFactory().getDefaultAddressSpace().getAddress(n);
  }
  public void run() throws Exception {
    verify("dart", "x28", "x23");
    verify("dart-r23", "x23", "x28");
  }

  private void verify(String compiler, String heapBase, String other) throws Exception {
    var l = getLanguage(new LanguageID("AARCH64:LE:64:dart"));
    p = new ProgramDB("object-chain", l, l.getCompilerSpecByID(new CompilerSpecID(compiler)), this);
    int tx = p.startTransaction("fixture");
    try {
      req(DartTarget.wordResult(p).equals(new VariableStorage(p, p.getRegister("x0"))),
          compiler + " word return");
      req(DartTarget.resultStorage(p, DoubleDataType.dataType)
              .equals(new VariableStorage(p, p.getRegister("d0"))), compiler + " floating return");
      var wide = Undefined.getUndefinedDataType(16);
      req(!DartTarget.resultStorage(p, wide).isCompoundStorage(), compiler + " default inferred x1");
      req(p.getCompilerSpec().getCallingConvention("__dart_pair").getStorageLocations(
              p, new ghidra.program.model.data.DataType[] {wide}, true, false)[0]
              .equals(new VariableStorage(p, p.getRegister("x1"), p.getRegister("x0"))),
          compiler + " joined result must keep x0 in the low word");
      var model = p.getCompilerSpec();
      req(DartTarget.heapBase(p).equals(p.getRegister(heapBase))
          && model.isGlobal(p.getRegister(heapBase).getAddress())
          && model.isGlobal(p.getRegister("x23").getAddress()) == compiler.equals("dart-r23"),
          compiler + " inconsistent heap register reservation");
      p.getMemory()
          .createInitializedBlock("code", a(0x1000), 0x3000, (byte) 0, monitor, false)
          .setExecute(true);
      var allocate = fn(0x1000, "allocation", "ret");
      var lines = new ArrayList<String>(List.of("stp x29,x30,[x15,#-16]!", "mov x29,x15"));
      for (int i = 0; i < 18; i++) lines.add("nop");
      lines.addAll(List.of("mov x0,x1", "ldp x29,x30,[x15],#16", "ret"));
      var forward = fn(0x1100, "framed_identity", lines.toArray(String[] ::new));
      var getter = fn(0x1200, "member_getter", "ldur x0,[x1,#7]", "ret");
      var root = fn(0x1300, "forward_then_read", "stp x29,x30,[x15,#-16]!", "mov x29,x15",
          "bl 0x1000", "mov x1,x0", "bl 0x1100", "ldur x0,[x0,#7]", "ldp x29,x30,[x15],#16", "ret");
      var wrong = fn(0x1400, "getter_not_owner", "stp x29,x30,[x15,#-16]!", "mov x29,x15",
          "bl 0x1000", "mov x1,x0", "bl 0x1200", "ldur x0,[x0,#7]", "ldp x29,x30,[x15],#16", "ret");
      var stored = fn(0x1500, "store_then_read", "stp x29,x30,[x15,#-16]!", "mov x29,x15",
          "bl 0x1000", "str x0,[x1,#8]", "ldr x2,[x1,#8]", "ldur x0,[x2,#7]",
          "ldp x29,x30,[x15],#16", "ret");
      var compressed = fn(0x1600, "compressed_store_read", "stp x29,x30,[x15,#-16]!", "mov x29,x15",
          "bl 0x1000", "str w0,[x1,#8]", "ldr w2,[x1,#8]", "add x2,x2," + heapBase + ",LSL #32",
          "ldur x0,[x2,#7]", "ldp x29,x30,[x15],#16", "ret");
      var wrongBase = fn(0x1800, "wrong_heap_register", "stp x29,x30,[x15,#-16]!", "mov x29,x15",
          "bl 0x1000", "str w0,[x1,#8]", "ldr w2,[x1,#8]", "add x2,x2," + other + ",LSL #32",
          "ldur x0,[x2,#7]", "ldp x29,x30,[x15],#16", "ret");
      var noHeap = fn(0x1700, "compressed_not_pointer", "stp x29,x30,[x15,#-16]!", "mov x29,x15",
          "bl 0x1000", "str w0,[x1,#8]", "ldr w2,[x1,#8]", "ldur x0,[x2,#7]",
          "ldp x29,x30,[x15],#16", "ret");
      Address record = p.getAddressFactory().getAddressSpace("OTHER").getAddress(0x200000000L);
      p.getMemory()
          .createInitializedBlock("DartObjects_isolate", record, 0x100, (byte) 0, monitor, false)
          .setArtificial(true);
      var facts = p.getUsrPropertyManager().createStringPropertyMap("ghidart.L2.objects.v1");
      facts.add(record,
          "{\"kind\":\"Class\",\"name\":\"Owner\",\"object\":{\"refId\":100,\"classId\":100,"
          + "\"unboxedFields\":0},\"layout\":{\"word\":8,\"size\":32,\"parentRef\":0}}");
      facts.add(record.add(8), "{\"kind\":\"Code\",\"object\":{\"refId\":101,\"ownerRef\":100}}");
      facts.add(record.add(16),
          "{\"kind\":\"Field\",\"name\":\"child\",\"object\":{\"refId\":102,\"ownerRefId\":100},"
          + "\"storage\":{\"isStatic\":false,\"offsetOrId\":8}}");
      DartObjectGraph.link(p, record.add(8), a(0x1000), RefType.DATA);
      // Same SDK helper in split and merged images. A store through the
      // returned pointer reads x0 but must not kill the forwarded result.
      String role = compiler.equals("dart")
          ? "object_store.allocate_growable_array_stub" : "stub.AllocateGrowableArray";
      var stub = fn(0x1900, "anonymous_stub", "ret");
      var list = fn(0x1a00, "list", "stp x29,x30,[x15,#-16]!", "mov x29,x15",
          "bl 0x1900", "mov x1,#16", "stur w1,[x0,#11]", "ldp x29,x30,[x15],#16", "ret");
      facts.add(record.add(24), "{\"kind\":\"Code\",\"object\":{\"refId\":103,\"ownerRef\":1}}");
      facts.add(record.add(32), "{\"kind\":\"RootReference\",\"name\":\"" + role + "\"}");
      DartObjectGraph.link(p, record.add(32), record.add(24), RefType.DATA);
      DartObjectGraph.link(p, record.add(24), stub.getEntryPoint(), RefType.DATA);
      analyze(list);
      for (var f : List.of(stub, list)) {
        req(f.getReturn().getVariableStorage().equals(DartTarget.wordResult(p)),
            role + " lost allocation result at " + f.getName());
      }
      analyze(root);
      req(DartValueAnalyzer.objectUses(p, root).stream().anyMatch(
              x -> x.kind().equals("field-read") && x.site().equals("00001314")),
          "proved layout did not survive framed identity return");
      analyze(wrong);
      req(DartValueAnalyzer.objectUses(p, wrong).stream().noneMatch(
              x -> x.kind().equals("field-read") && x.site().equals("00001414")),
          "member value borrowed owner's layout");
      analyze(stored);
      req(DartValueAnalyzer.objectUses(p, stored).stream().anyMatch(
              x -> x.kind().equals("field-read") && x.site().equals("00001514")),
          "stored object layout not recovered");
      var overwritten = fn(0x3200, "possible_alias", "stp x29,x30,[x15,#-16]!", "mov x29,x15",
          "bl 0x1000", "str x0,[x1,#8]", "str x4,[x3,#8]", "ldr x2,[x1,#8]", "ldur x0,[x2,#7]",
          "ldp x29,x30,[x15],#16", "ret");
      analyze(overwritten);
      req(DartValueAnalyzer.objectUses(p, overwritten).stream().noneMatch(
          x -> x.kind().equals("field-read")), "a possible alias must kill the stored layout");
      analyze(compressed);
      req(DartValueAnalyzer.objectUses(p, compressed)
              .stream()
              .anyMatch(x -> x.kind().equals("field-read") && x.site().equals("00001618")),
          "compressed store/read layout not recovered after HBS");
      analyze(wrongBase);
      req(DartValueAnalyzer.objectUses(p, wrongBase).stream().noneMatch(
              x -> x.kind().equals("field-read") && x.site().equals("00001818")),
          compiler + " accepted a shift of " + other + " as a heap base");
      analyze(noHeap);
      req(DartValueAnalyzer.objectUses(p, noHeap).stream().noneMatch(
              x -> x.kind().equals("field-read") && x.site().equals("00001714")),
          "compressed bits were treated as full pointer without HBS");
      verifyDispatch(record);
      verifyStrippedGetter(record, getter);
      verifyStrippedMethod(record);
      verifyRefreshScope(root, forward);
      verifyLateError(record.add(192));
      verifyTypeTest(record.add(216));
      verifyRuntimeFieldTypes(record);
      println("DART_COMPRESSED_FIELD_PASS low32 store/read preserves compression; requires actual "
              + "HBS restoration");
      println("DART_OBJECT_CHAIN_PASS " + compiler + " allocation -> framed return summary -> field; store/read "
              + "layout; reject member-as-owner");
    } finally {
      p.endTransaction(tx, false);
      p.release(this);
    }
  }
  // A factory can return either of two stable pool objects. The two methods
  // share the result class, not a target address or an instance identity.
  void verifyDispatch(Address record) throws Exception {
    var facts = p.getUsrPropertyManager().getStringPropertyMap(DartObjectGraph.FACTS);
    var options = p.getOptions("ghidart.L2");
    options.setInt("isolate.cidBits", 20);
    var layout = new ghidra.program.model.data.StructureDataType("Owner", 32);
    layout.replaceAtOffset(8, ghidra.program.model.data.QWordDataType.dataType, 8, "child", null);
    p.getDataTypeManager().addDataType(layout, null);
    var owner = com.google.gson.JsonParser.parseString(facts.getString(record)).getAsJsonObject();
    owner.getAsJsonObject("layout").addProperty("typePath", "/Owner");
    facts.add(record, owner.toString());
    fn(0x2000, "choose", "cbz x1,0x200c", "ldr x0,[x27,#16]", "b 0x2010", "ldr x0,[x27,#24]", "ret");
    fn(0x2100, "first", "ldr x0,[x27,#16]", "ret");
    fn(0x2200, "second", "ldr x0,[x27,#16]", "ret");
    var caller = fn(0x2300, "choose_and_read", "stp x29,x30,[x15,#-16]!", "mov x29,x15",
        "bl 0x2000", "mov x1,x0", "ldur x0,[x1,#-1]", "ubfx x0,x0,#12,#20",
        "ldr x30,[x21,x0,LSL #3]", "blr x30", "ldur x0,[x0,#7]", "ldp x29,x30,[x15],#16", "ret");
    facts.add(record.add(40), """
        {"kind":"Class","object":{"refId":105,"classId":101,"unboxedFields":0},"layout":{"word":8,"size":16}}""");
    for (int i = 0; i < 2; i++) {
      var instance = record.add(48 + i * 8);
      var slot = record.add(64 + i * 8);
      facts.add(instance, "{\"serialized\":{\"refId\":" + (106 + i) + ",\"cid\":" + (100 + i) + "}}");
      facts.add(slot, """
          {"kind":"TAGGED","bits":0,"stableTaggedBits":0,"poolRef":42}""");
      DartObjectGraph.link(p, slot, instance, RefType.DATA);
      DartObjectGraph.link(p, a(0x2004 + i * 8), slot, RefType.READ);
      DartObjectGraph.link(p, a(0x2100 + i * 256), record.add(64), RefType.READ);
      facts.add(record.add(80 + i * 8), "{\"kind\":\"DispatchCodeIndex\",\"index\":" + (4196 + i)
          + ",\"target\":\"" + a(0x2100 + i * 256) + "\"}");
    }
    analyze(caller);
    req(targets(caller) == 2, "both exact CIDs must resolve");
    req(hasField(caller), "both dispatch results are Owner");
    req(decompile(caller).contains("->child"), "native C lost the common field");
    analyze(caller);
    req(decompile(caller).contains("->child"), "repeat analysis lost the common field");
    // An input-only stack override must not hide the two possible return sources.
    var stacked = fn(0x3900, "stack_dispatch", "stp x29,x30,[x15,#-16]!", "mov x29,x15",
        "sub x15,x15,#16", "bl 0x2000", "mov x1,x0", "ldur x0,[x1,#-1]",
        "ubfx x0,x0,#12,#20", "stp x5,x1,[x15]", "add x7,x0,#0",
        "ldr x30,[x21,x7,LSL #3]", "blr x30", "tbz w0,#4,0x3934", "nop",
        "ldur x0,[x0,#7]", "mov x15,x29", "ldp x29,x30,[x15],#16", "ret");
    analyze(stacked);
    req(DartValueAnalyzer.callInputs(p, stacked).stream().anyMatch(
        input -> input.site().equals("00003928") && "receiver".equals(input.argumentName())),
        "missing stack receiver");
    req(targets(stacked) == 2 && decompile(stacked).contains("->child"),
        "stack inputs masked dispatch return: " + decompile(stacked));
    // Both targets return Owner. Its CID selects just the first method
    // for the second call. Remove one return source and re-run in place.
    var chain = fn(0x3300, "dispatch_twice", "stp x29,x30,[x15,#-16]!", "mov x29,x15",
        "bl 0x2000", "mov x1,x0", "ldur x0,[x1,#-1]", "ubfx x0,x0,#12,#20",
        "ldr x30,[x21,x0,LSL #3]", "blr x30", "mov x1,x0", "ldur x0,[x1,#-1]",
        "ubfx x0,x0,#12,#20", "ldr x30,[x21,x0,LSL #3]", "blr x30",
        "ldur x0,[x0,#7]", "ldp x29,x30,[x15],#16", "ret");
    analyze(chain);
    var chainC = decompile(chain);
    req(targets(chain) == 3 && chainC.contains("->child") && chainC.contains("first("),
        "lost second dispatch or devirtualization: " + chainC);
    req(java.util.Arrays.stream(p.getReferenceManager().getReferencesFrom(a(0x331c)))
        .noneMatch(r -> r.getReferenceType() == RefType.CALL_OVERRIDE_UNCONDITIONAL),
        "polymorphic first dispatch must not receive CALL_OVERRIDE_UNCONDITIONAL");
    req(java.util.Arrays.stream(p.getReferenceManager().getReferencesFrom(a(0x3330)))
        .anyMatch(r -> r.getReferenceType() == RefType.CALL_OVERRIDE_UNCONDITIONAL
            && r.getToAddress().equals(a(0x2100))),
        "unique second dispatch must receive CALL_OVERRIDE_UNCONDITIONAL");
    DartObjectGraph.unlink(p, a(0x2200), record.add(64), RefType.READ);
    analyze(chain);
    req(targets(chain) == 2 && !decompile(chain).contains("->child"), "stale second dispatch");
    req(java.util.Arrays.stream(p.getReferenceManager().getReferencesFrom(a(0x3330)))
        .noneMatch(r -> r.getReferenceType().isCall()), "stale devirtualized call survived");
    DartObjectGraph.link(p, a(0x2200), record.add(64), RefType.READ);
    verifyNestedDispatch(record);
    verifyDispatchInputs(record);
    DartObjectGraph.unlink(p, a(0x2200), record.add(64), RefType.READ);
    DartObjectGraph.link(p, a(0x2200), record.add(72), RefType.READ);
    analyze(caller);
    req(targets(caller) == 2 && !hasField(caller), "conflicting results retained the field");
    req(!decompile(caller).contains("->child"), "stale native result type survived");
    options.setInt("isolate.cidBits", 16);
    analyze(caller);
    req(targets(caller) == 0, "wrong header layout accepted");
    options.setInt("isolate.cidBits", 20);
    facts.remove(record.add(88));
    analyze(caller);
    req(targets(caller) == 0 && !hasField(caller), "one missing slot cannot prove a singleton");
    req(java.util.Arrays.stream(p.getReferenceManager().getReferencesFrom(a(0x231c)))
        .noneMatch(ref -> ref.getReferenceType().isCall()), "stale computed call survived");
  }

  void verifyTypeTest(Address record) throws Exception {
    var test = fn(0x3600, "check_map", "ret");
    var caller = fn(0x3700, "use_map", "stp x29,x30,[x15,#-16]!", "mov x29,x15",
        "mov x0,x1", "bl 0x3600", "ldur x0,[x0,#7]", "ldp x29,x30,[x15],#16", "ret");
    var facts = p.getUsrPropertyManager().getStringPropertyMap(DartObjectGraph.FACTS);
    facts.add(record, "{\"kind\":\"Code\",\"object\":{\"refId\":127,\"ownerRef\":128}}");
    facts.add(record.add(8), "{\"kind\":\"Type\",\"type\":{}}");
    DartObjectGraph.link(p, record, test.getEntryPoint(), RefType.DATA);
    analyze(caller);
    var code = decompile(caller);
    req(caller.getParameterCount() == 1 && !code.contains("extraout_")
        && code.contains("check_map(" + caller.getParameter(0).getName() + ")"), code);
  }

  // Closed-world !ImplementedBit propagates runtime field layout across hops,
  // while ImplementedBit=1 (`implements`) must block layout propagation.
  void verifyRuntimeFieldTypes(Address record) throws Exception {
    var facts = p.getUsrPropertyManager().getStringPropertyMap(DartObjectGraph.FACTS);
    var childLayout = new ghidra.program.model.data.StructureDataType("Child", 16);
    childLayout.replaceAtOffset(8, ghidra.program.model.data.QWordDataType.dataType, 8, "val", null);
    p.getDataTypeManager().addDataType(childLayout, null);
    // refId 129 = Child class, 130 = Child.val field, 131 = Type(Child), 132 = Owner.typedChild field
    facts.add(record.add(232),
        "{\"kind\":\"Class\",\"name\":\"Child\",\"object\":{\"refId\":129,\"classId\":129,"
        + "\"stateBits\":0,\"unboxedFields\":0},\"layout\":{\"word\":8,\"size\":16,\"parentRef\":0,\"typePath\":\"/Child\"}}");
    facts.add(record.add(240),
        "{\"kind\":\"Field\",\"name\":\"val\",\"object\":{\"refId\":130,\"ownerRefId\":129},"
        + "\"storage\":{\"isStatic\":false,\"offsetOrId\":8}}");
    facts.add(record.add(248),
        "{\"type\":{\"refId\":131},\"typeClassRef\":129}");
    facts.add(record.add(256),
        "{\"kind\":\"Field\",\"name\":\"typedChild\",\"object\":{\"refId\":132,\"ownerRefId\":100,\"typeRefId\":131},"
        + "\"storage\":{\"isStatic\":false,\"offsetOrId\":16}}");
    var chain = fn(0x3800, "read_child_val", "stp x29,x30,[x15,#-16]!", "mov x29,x15",
        "bl 0x1000", "ldur x0,[x0,#15]", "ldur x0,[x0,#7]", "ldp x29,x30,[x15],#16", "ret");
    analyze(chain);
    req(DartValueAnalyzer.objectUses(p, chain).stream().anyMatch(
            x -> x.kind().equals("field-read") && x.site().equals("00003810")),
        "unimplemented closed-world runtime field layout not propagated");
    // Flip Child's ImplementedBit (bit 1 = 2): `implements` must block propagation.
    facts.add(record.add(232),
        "{\"kind\":\"Class\",\"name\":\"Child\",\"object\":{\"refId\":129,\"classId\":129,"
        + "\"stateBits\":2,\"unboxedFields\":0},\"layout\":{\"word\":8,\"size\":16,\"parentRef\":0,\"typePath\":\"/Child\"}}");
    analyze(chain);
    req(DartValueAnalyzer.objectUses(p, chain).stream().noneMatch(
            x -> x.kind().equals("field-read") && x.site().equals("00003810")),
        "implemented class falsely propagated runtime field layout");
  }

  void verifyLateError(Address record) throws Exception {
    var error = fn(0x3400, "late_failure", "ret");
    var caller = fn(0x3500, "read_late", "stp x29,x30,[x15,#-16]!", "mov x29,x15",
        "mov x9,#0x4321", "bl 0x3400", "bl 0x2000", "ldp x29,x30,[x15],#16", "ret");
    var facts = p.getUsrPropertyManager().getStringPropertyMap(DartObjectGraph.FACTS);
    facts.add(record, "{\"kind\":\"Code\"}");
    facts.add(record.add(8), "{\"kind\":\"RootReference\",\"name\":\"stub.LateInitializationErrorSharedWithFPURegs\"}");
    DartObjectGraph.link(p, record.add(8), record, RefType.DATA);
    DartObjectGraph.link(p, record, error.getEntryPoint(), RefType.DATA);
    // Match a user who opened the decompiler before running Analyze Functions.
    var dc = new ghidra.app.decompiler.DecompInterface();
    try {
      req(dc.openProgram(p), dc.getLastMessage());
      analyze(caller);
      dc.flushCache();
      var result = dc.decompileFunction(caller, 20, monitor);
      req(result.decompileCompleted(), result.getErrorMessage());
      String code = result.getDecompiledFunction().getC();
      req(code.contains("late_failure(0x4321)") && !code.contains("choose("), code);
    } finally {
      dc.dispose();
    }
    facts.remove(record.add(8));
    analyze(caller);
    req(decompile(caller).contains("choose("), "late field error still masks the next call");
  }

  void verifyStrippedGetter(Address record, Function getter) throws Exception {
    var facts = p.getUsrPropertyManager().getStringPropertyMap(DartObjectGraph.FACTS);
    var method = record.add(144);
    var info = """
        {"functionInfo":{"refId":118,"ownerRefId":100,"signatureRefId":1,
         "hasThis":true,"role":"ImplicitGetter"}}""";
    facts.add(method, info);
    DartObjectGraph.link(p, method, getter.getEntryPoint(), RefType.DATA);
    analyze(getter);
    var uses = DartValueAnalyzer.objectUses(p, getter);
    req(uses.stream().anyMatch(x -> x.kind().equals("receiver-input"))
        && uses.stream().anyMatch(x -> x.kind().equals("field-read")), "stripped getter " + uses);
    // An identical body may also implement an unrelated method. Its missing
    // arity must veto the receiver even though the getter still exists.
    var alias = record.add(152);
    facts.add(alias, info.replace("118", "119").replace("ImplicitGetter", "RegularFunction"));
    DartObjectGraph.link(p, alias, getter.getEntryPoint(), RefType.DATA);
    analyze(getter);
    req(DartValueAnalyzer.objectUses(p, getter).stream().noneMatch(
        x -> x.kind().equals("receiver-input") || x.kind().equals("field-read")),
        "ambiguous shared getter retained its receiver");
  }

  void verifyStrippedMethod(Address record) throws Exception {
    var facts = p.getUsrPropertyManager().getStringPropertyMap(DartObjectGraph.FACTS);
    var method = record.add(160);
    String info = """
        {"functionInfo":{"refId":120,"ownerRefId":100,"signatureRefId":1,
         "hasThis":true,"role":"RegularFunction"}}""";
    facts.add(method, info);
    var reg = fn(0x3000, "instance_reg", "ldur x0,[x1,#7]", "ret");
    var stack = fn(0x3100, "instance_stack", "ldr x1,[x15]", "ldur x0,[x1,#7]", "ret");
    DartObjectGraph.link(p, method, reg.getEntryPoint(), RefType.DATA);
    DartObjectGraph.link(p, method, stack.getEntryPoint(), RefType.DATA);
    analyze(reg);
    req(DartValueAnalyzer.objectUses(p, reg).stream().anyMatch(x -> x.kind().equals("field-read")),
        "missing field on a register receiver without a signature");
    analyze(stack);
    req(stack.getParameterCount() == 1 && stack.getParameter(0).getVariableStorage().isStackStorage()
        && DartValueAnalyzer.objectUses(p, stack).stream().noneMatch(x -> x.kind().equals("receiver-input")),
        "one live stack parameter cannot establish arity");
    facts.add(method, info.replace("true", "false"));
    analyze(reg);
    req(DartValueAnalyzer.objectUses(p, reg).stream().noneMatch(x -> x.kind().equals("field-read")),
        "a static method retained the receiver layout");
  }

  // Both implementations ignore this and read only w2. The caller passes
  // w2 straight through; without a call contract it disappears from C.
  void verifyDispatchInputs(Address record) throws Exception {
    var facts = p.getUsrPropertyManager().getStringPropertyMap(DartObjectGraph.FACTS);
    var caller = fn(0x2500, "forward_flag", "stp x29,x30,[x15,#-16]!", "mov x29,x15",
        "cbz x1,0x2514", "ldr x1,[x27,#16]", "b 0x2518", "ldr x1,[x27,#24]",
        "ldur x0,[x1,#-1]", "ubfx x0,x0,#12,#20", "ldr x30,[x21,x0,LSL #3]",
        "blr x30", "ldp x29,x30,[x15],#16", "ret");
    var site = a(0x2524);
    var original = List.of(facts.getString(record.add(80)), facts.getString(record.add(88)));
    for (int i = 0; i < 2; i++) {
      int entry = 0x2600 + i * 256;
      fn(entry, "flag_" + i, "tbnz w2,#4,0x" + Integer.toHexString(entry + 12),
          "ldr x0,[x27,#16]", "ret", "ldr x0,[x27,#24]", "ret");
      DartObjectGraph.link(p, a(0x250c + i * 8), record.add(64 + i * 8), RefType.READ);
      var method = record.add(128 + i * 8);
      facts.add(method, """
          {"functionInfo":{"refId":%d,"ownerRefId":100,"signatureRefId":0,
           "hasThis":true,"role":"RegularFunction"}}""".formatted(116 + i));
      DartObjectGraph.link(p, method, a(entry), RefType.DATA);
      facts.add(record.add(80 + i * 8), original.get(i).replace(
          a(0x2100 + i * 256).toString(), a(entry).toString()));
    }
    for (int pass = 0; pass < 2; pass++) {
      analyze(caller);
      var code = decompile(caller);
      req(caller.getParameterCount() == 2 && code.contains("param_2)"), "lost live flag: " + code);
      req(DartValueAnalyzer.savedValues(p, caller).calls().stream().anyMatch(
          c -> c.site().equals(site.toString()) && c.input() == 1 && c.width() == 4), "stale call inputs");
    }
    fn(0x2800, "other_flag", "tbnz w3,#4,0x280c", "ldr x0,[x27,#16]", "ret",
        "ldr x0,[x27,#24]", "ret");
    DartObjectGraph.link(p, record.add(136), a(0x2800), RefType.DATA);
    String second = facts.getString(record.add(88));
    facts.add(record.add(88), second.replace(a(0x2700).toString(), a(0x2800).toString()));
    analyze(caller);
    req(targets(caller) == 2, "lost targets when argument registers disagree");
    req(caller.getParameterCount() == 1, "disagreeing targets kept stale flag: " + decompile(caller));
    facts.add(record.add(88), second);
    analyze(caller);
    var manual = new ghidra.program.model.data.FunctionDefinitionDataType("manual", p.getDataTypeManager());
    manual.setCallingConvention("__dart");
    manual.setReturnType(DoubleDataType.dataType);
    ghidra.program.model.pcode.HighFunctionDBUtil.writeOverride(caller, site, manual);
    analyze(caller);
    int remaining = 0;
    var space = ghidra.program.model.pcode.HighFunction.findOverrideSpace(caller);
    for (var symbol : p.getSymbolTable().getSymbols(site)) {
      if (!symbol.getParentNamespace().equals(space)) continue;
      var override = ghidra.program.model.pcode.HighFunctionDBUtil.readOverride(symbol);
      if (override == null) continue;
      remaining++;
      var signature = (ghidra.program.model.listing.FunctionSignature) override.getDataType();
      req(signature.getReturnType().isEquivalent(DoubleDataType.dataType), "manual return overwritten");
    }
    req(remaining == 1, "manual dispatch prototype lost or duplicated");
    facts.add(record.add(80), original.get(0));
    facts.add(record.add(88), original.get(1));
  }

  void verifyNestedDispatch(Address record) throws Exception {
    var facts = p.getUsrPropertyManager().getStringPropertyMap(DartObjectGraph.FACTS);
    var nested = fn(0x2400, "nested", "stp x29,x30,[x15,#-16]!", "mov x29,x15",
        "cbz x1,0x2414", "ldr x0,[x27,#32]", "b 0x2418", "ldr x0,[x27,#40]",
        "ldur x1,[x0,#7]", "ldur x0,[x1,#-1]", "ubfx x0,x0,#12,#20",
        "ldr x30,[x21,x0,LSL #3]", "blr x30", "ldur x0,[x0,#7]", "ldp x29,x30,[x15],#16", "ret");
    for (int i = 0; i < 2; i++) {
      var holder = record.add(96 + i * 8);
      var slot = record.add(112 + i * 8);
      facts.add(holder, """
          {"serialized":{"refId":%d,"cid":100},"immutable":true,
           "instanceSlots":[{"byteOffset":8,"targetRef":%d}]}""".formatted(112 + i, 106 + i));
      facts.add(slot, facts.getString(record.add(64)));
      DartObjectGraph.link(p, slot, holder, RefType.DATA);
      DartObjectGraph.link(p, a(0x240c + i * 8), slot, RefType.READ);
    }
    analyze(nested);
    req(targets(nested) == 2, "merged holders lost a receiver");
    var second = record.add(104);
    facts.add(second, facts.getString(second).replace("true", "false"));
    analyze(nested);
    req(targets(nested) == 0, "mutable branch was folded as a constant");
  }

  String decompile(Function caller) throws Exception {
    var dc = new ghidra.app.decompiler.DecompInterface();
    try {
      req(dc.openProgram(p), dc.getLastMessage());
      var result = dc.decompileFunction(caller, 20, monitor);
      req(result.decompileCompleted(), result.getErrorMessage());
      return result.getDecompiledFunction().getC();
    } finally {
      dc.dispose();
    }
  }

  long targets(Function caller) {
    return DartValueAnalyzer.uses(p, caller).stream().filter(x -> x.kind().equals("call-target")).count();
  }

  boolean hasField(Function caller) {
    return DartValueAnalyzer.objectUses(p, caller).stream().anyMatch(
        x -> x.kind().equals("field-read") && x.site().equals("00002320"));
  }

  void verifyRefreshScope(Function root, Function callee) throws Exception {
    var log = new ghidra.app.util.importer.MessageLog();
    var entry = callee.getEntryPoint();
    req(DartValueAnalyzer.savedValues(p, callee).status() == DartValueAnalyzer.ValueStatus.SUMMARY,
        "expected a provisional callee");
    req(DartAbiAnalyzer.localCallGraph(p, root, monitor, log).contains(entry),
        "reanalysis reused a provisional callee");
    var prior = callee.getSignatureSource();
    callee.setSignatureSource(SourceType.USER_DEFINED);
    req(!DartAbiAnalyzer.localCallGraph(p, root, monitor, log).contains(entry),
        "reanalysis scheduled a user signature");
    callee.setSignatureSource(prior);
    analyze(callee);
    req(!DartAbiAnalyzer.localCallGraph(p, root, monitor, log).contains(entry),
        "reanalysis scheduled an independently analyzed callee");
    analyze(root);
    req(DartValueAnalyzer.savedValues(p, callee).status() == DartValueAnalyzer.ValueStatus.FULL,
        "reanalysis lost the full callee result");
  }

  void analyze(Function f) throws Exception {
    var log = new ghidra.app.util.importer.MessageLog();
    req(new DartValueAnalyzer().analyzeFunction(p, f, monitor, log), log.toString());
  }
  Function fn(long n, String name, String... lines) throws Exception {
    Assemblers.getAssembler(p).assemble(a(n), lines);
    var f = p.getFunctionManager().createFunction(
        name, a(n), new AddressSet(a(n), a(n + 4L * lines.length - 1)), SourceType.ANALYSIS);
    for (var i : p.getListing().getInstructions(f.getBody(), true))
      if (i.getFlowType().isCall())
        for (var target : i.getFlows())
          p.getReferenceManager().addMemoryReference(
              i.getAddress(), target, RefType.UNCONDITIONAL_CALL, SourceType.ANALYSIS, 0);
    return f;
  }
  void req(boolean b, String m) {
    if (!b)
      throw new AssertionError(m);
  }
}
