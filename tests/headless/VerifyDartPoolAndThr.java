import ghidart.analysis.DartFunctionAnalyzer;
import ghidart.analysis.DartThreadAnalyzer;
import ghidart.listing.DartSlotViews;
import ghidart.snapshot.DartObjectGraph;
import ghidart.snapshot.DartPoolValues;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.script.GhidraScript;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.data.CategoryPath;
import ghidra.program.model.data.DataTypeConflictHandler;
import ghidra.program.model.data.QWordDataType;
import ghidra.program.model.data.StructureDataType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.SourceType;
import java.util.HexFormat;

/** Synthetic x64 tests for PP constant lifting, class/field navigation, and THR static/barrier typing. */
public class VerifyDartPoolAndThr extends GhidraScript {
  private static void require(boolean ok, String reason) {
    if (!ok) throw new AssertionError(reason);
  }

  @Override
  public void run() throws Exception {
    var p = currentProgram;
    var block = p.getMemory().createInitializedBlock("managed", toAddr(0x1000), 0x1000, (byte) 0, monitor, false);
    block.setExecute(true);
    var anchor = p.getAddressFactory().getAddressSpace("OTHER").getAddress(0x200000000L);
    p.getMemory().createInitializedBlock("DartObjects_isolate", anchor, 0x200, (byte) 0, monitor, false)
        .setArtificial(true);
    p.getUsrPropertyManager().createStringPropertyMap(DartObjectGraph.FACTS);

    poolConstantLifting();
    poolClassNavigationAndStaticFields();
    println("POOL_THR_PASS PP CPOOLREF lifting, opIndex=0 navigation, class layouts, static tables and THR barriers");
  }

  private void poolConstantLifting() throws Exception {
    var p = currentProgram;
    var anchor = p.getAddressFactory().getAddressSpace("OTHER").getAddress(0x200000000L);
    var facts = p.getUsrPropertyManager().getStringPropertyMap(DartObjectGraph.FACTS);
    p.getOptions("ghidart.L2").setString("ghidart.L2.isolate.cids", "{\"instance\":45}");

    Address constObjRec = anchor.add(8 * 8L);
    Address ownerClsRec = anchor.add(9 * 8L);
    Address fieldRec = anchor.add(10 * 8L);
    Address nullRec = anchor.add(11 * 8L);
    facts.add(constObjRec, "{\"serialized\":{\"refId\":8,\"cid\":45,\"references\":[],\"scalars\":[]}}");
    DartObjectGraph.name(p, ownerClsRec, "Class Packages::demo::demo.dart::MyClass");
    facts.add(fieldRec, "{\"kind\":\"Field\",\"object\":{\"refId\":10,\"ownerRefId\":9},"
        + "\"storage\":{\"isStatic\":true,\"offsetOrId\":7}}");
    DartObjectGraph.name(p, fieldRec, "Field _token@123456");
    facts.add(nullRec, "{\"baseRole\":\"null\"}");

    Address immSlot = anchor.add(12 * 8L);
    Address constObjSlot = anchor.add(13 * 8L);
    Address fieldSlot = anchor.add(14 * 8L);
    Address patchableSlot = anchor.add(15 * 8L);
    long piBits = Double.doubleToRawLongBits(3.141592653589793);
    facts.add(immSlot, "{\"poolRef\":1,\"index\":0,\"bits\":16,\"kind\":\"IMMEDIATE\","
        + "\"refId\":0,\"imm\":" + piBits + ",\"stableTaggedBits\":17,\"patchable\":false}");
    facts.add(constObjSlot, "{\"poolRef\":1,\"index\":1,\"bits\":17,\"kind\":\"TAGGED\","
        + "\"refId\":8,\"imm\":0,\"stableTaggedBits\":17,\"patchable\":false}");
    facts.add(fieldSlot, "{\"poolRef\":1,\"index\":2,\"bits\":17,\"kind\":\"TAGGED\","
        + "\"refId\":10,\"imm\":0,\"stableTaggedBits\":17,\"patchable\":false}");
    facts.add(patchableSlot, "{\"poolRef\":1,\"index\":3,\"bits\":1,\"kind\":\"TAGGED\","
        + "\"refId\":11,\"imm\":0,\"stableTaggedBits\":17,\"patchable\":true}");
    DartObjectGraph.link(p, constObjSlot, constObjRec, RefType.DATA);
    DartObjectGraph.link(p, fieldSlot, fieldRec, RefType.DATA);
    DartObjectGraph.link(p, patchableSlot, nullRec, RefType.DATA);

    // 1. MOVSD XMM0, [PP + 0xf]; MOVSD [RDI], XMM0 -> folds double constant 3.14159...
    var dblFn = discover(0x1100, "554889e5f2410f10470ff20f11075dc3");
    DartObjectGraph.link(p, toAddr(0x1104), immSlot, RefType.READ);
    String dblC = decompile(dblFn);
    require(dblC.contains("3.14159") && !dblC.contains("PP + 0xf"),
        "MOVSD PP immediate did not fold as double constant: " + dblC);

    // 2. CMP RDI, [PP + 0x17] (const_Object); MOV RAX, [PP + 0x1f] (Field);
    //    MOV RAX, [PP + 0x27] (patchable null -> MUST stay live memory load).
    var cmpFn = discover(0x1140, "554889e5493b7f177406498b471f5dc3498b47275dc3");
    DartObjectGraph.link(p, toAddr(0x1144), constObjSlot, RefType.READ);
    DartObjectGraph.link(p, toAddr(0x114a), fieldSlot, RefType.READ);
    DartObjectGraph.link(p, toAddr(0x1150), patchableSlot, RefType.READ);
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
    var poolBase = DartSlotViews.exportedStructure(p, "DartObjectPool", 0x40, monitor);
    Address ppSlot = poolBase.add(0x18);
    Address codeTarget = toAddr(0x1100);
    DartSlotViews.dataReference(p, ppSlot, codeTarget);
    require(p.getReferenceManager().getReference(ppSlot, codeTarget, -1) != null, "legacy -1 ref");
    DartSlotViews.operandDataReference(p, ppSlot, codeTarget);
    require(p.getReferenceManager().getReference(ppSlot, codeTarget, 0) != null
        && p.getReferenceManager().getReference(ppSlot, codeTarget, -1) == null,
        "operandDataReference must migrate PP->target ref from -1 to opIndex 0");

    // 2. ClassRef resolution and const Instance field decoding via /Dart/L2 layout.
    var dtm = p.getDataTypeManager();
    var l2Path = new CategoryPath("/Dart/L2/isolate");
    var enumStruct = new StructureDataType(l2Path, "CID_900_DemoLocale", 0x20, dtm);
    enumStruct.replaceAtOffset(0, QWordDataType.dataType, 8, "tags", null);
    enumStruct.replaceAtOffset(8, QWordDataType.dataType, 8, "index_8", null);
    enumStruct.replaceAtOffset(0x10, QWordDataType.dataType, 8, "_name@1234_10", null);
    dtm.addDataType(enumStruct, DataTypeConflictHandler.REPLACE_HANDLER);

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
        + "\"refId\":18,\"imm\":0,\"stableTaggedBits\":17,\"patchable\":false}");
    DartObjectGraph.link(p, enumSlotRec, enumInstRec, RefType.DATA);

    var enumInfo = DartPoolValues.describeSlotRecord(p, enumSlotRec);
    require(enumInfo != null && "const DemoLocale.zhCn".equals(enumInfo.summary()),
        "Expected enum summary const DemoLocale.zhCn, got: " + (enumInfo == null ? "null" : enumInfo.summary()));
    require(enumInfo.primaryClass() != null
        && "Packages::demo::locale.dart::DemoLocale".equals(enumInfo.primaryClass().qualifiedName())
        && "/Dart/L2/isolate/CID_900_DemoLocale".equals(enumInfo.primaryClass().typePath()),
        "Expected ClassRef with qualifiedName & typePath: " + enumInfo.primaryClass());
    var decoded = DartPoolValues.decodedInstanceFields(p, enumSlotRec);
    require(decoded.size() == 2
        && "index".equals(decoded.get(0).fieldName()) && decoded.get(0).valueSummary().startsWith("56 ")
        && "_name".equals(decoded.get(1).fieldName()) && "\"zhCn\"".equals(decoded.get(1).valueSummary()),
        "Unexpected decoded const fields: " + decoded);

    // 3. Structural THR write_barrier_wrapper_RDI, array_write_barrier_entry,
    //    and DartStaticFieldTable struct typing (THR->field_table_values->MyClass__token).
    var wbRdiFn = discover(0x1200,
        "554889e5448a5fff41c1eb0245235e50448458ff740741ff96a00500004889f85dc3");
    var arrWbFn = discover(0x1240,
        "554889e549894500448a5aff41c1eb0245235e50448458ff740741ff96000200004889d05dc3");
    var staticLoadFn = discover(0x1280, "554889e5498b4670488b40385dc3");

    var thrBase = DartSlotViews.exportedStructure(p, "DartThread", 0x600, monitor);
    var thrOwner = DartSlotViews.exportedOwner(p, "DartThread");
    DartSlotViews.slot(p, thrBase.add(0x70), thrOwner,
        "field_table_values", "Synthetic field_table_values for static table test", SourceType.ANALYSIS);
    DartThreadAnalyzer.recordProvedThreadRole(p, "field_table_values", 0x70);
    var barrierRegion = new AddressSet(toAddr(0x1200), toAddr(0x1290));
    DartThreadAnalyzer.publishThreadAccesses(p, barrierRegion, monitor);

    require(DartThreadAnalyzer.provedThreadOffset(p, "write_barrier_mask") == 0x50,
        "write_barrier_mask not proved");
    require(DartThreadAnalyzer.provedThreadOffset(p, "write_barrier_wrapper_RDI") == 0x5a0,
        "write_barrier_wrapper_RDI not proved");
    require(DartThreadAnalyzer.provedThreadOffset(p, "array_write_barrier_entry") == 0x200,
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
        + "\"refId\":20,\"imm\":0,\"stableTaggedBits\":17,\"patchable\":false}");
    DartObjectGraph.link(p, emptyStrSlot, emptyStrRec, RefType.DATA);

    facts.add(typedDataRec, "{\"serialized\":{\"refId\":22,\"cid\":132,\"references\":[],"
        + "\"scalars\":[16,4,-1],\"dataOffset\":64,\"dataLength\":64}}");
    DartObjectGraph.link(p, typedDataRec, toAddr(0x1040), RefType.DATA);
    facts.add(typedDataSlot, "{\"poolRef\":1,\"index\":6,\"bits\":17,\"kind\":\"TAGGED\","
        + "\"refId\":22,\"imm\":0,\"stableTaggedBits\":17,\"patchable\":false}");
    DartObjectGraph.link(p, typedDataSlot, typedDataRec, RefType.DATA);

    facts.add(recordRec, "{\"serialized\":{\"refId\":24,\"cid\":67,\"references\":[17,11],"
        + "\"scalars\":[2],\"dataOffset\":-1,\"dataLength\":0}}");
    facts.add(recordSlot, "{\"poolRef\":1,\"index\":7,\"bits\":17,\"kind\":\"TAGGED\","
        + "\"refId\":24,\"imm\":0,\"stableTaggedBits\":17,\"patchable\":false}");
    DartObjectGraph.link(p, recordSlot, recordRec, RefType.DATA);

    facts.add(prefixNameRec, "{\"inheritedString\":{\"value\":\"deferred_pkg\"}}");
    facts.add(prefixRec, "{\"declaration\":{\"cid\":46,\"refId\":27,\"nameRefId\":26,\"ownerRefId\":-1,\"signatureRefId\":-1},"
        + "\"serialized\":{\"refId\":27,\"cid\":46,\"references\":[26,11],\"scalars\":[1,1],\"dataOffset\":-1,\"dataLength\":0}}");
    facts.add(prefixSlot, "{\"poolRef\":1,\"index\":8,\"bits\":17,\"kind\":\"TAGGED\","
        + "\"refId\":27,\"imm\":0,\"stableTaggedBits\":17,\"patchable\":false}");
    DartObjectGraph.link(p, prefixSlot, prefixRec, RefType.DATA);

    var emptyInfo = DartPoolValues.describeSlotRecord(p, emptyStrSlot);
    require(emptyInfo != null && emptyInfo.kind() == DartPoolValues.Kind.STRING
        && "String \"\"".equals(emptyInfo.summary()) && "".equals(emptyInfo.stringLiteral()),
        "Expected empty String \"\", got: " + emptyInfo);
    var tdInfo = DartPoolValues.describeSlotRecord(p, typedDataSlot);
    require(tdInfo != null && tdInfo.kind() == DartPoolValues.Kind.TYPED_DATA
        && "TypedData[16 x 4B]".equals(tdInfo.summary()) && toAddr(0x1040).equals(tdInfo.fileTarget()),
        "Expected TypedData[16 x 4B] with fileTarget, got: " + tdInfo);
    var recInfo = DartPoolValues.describeSlotRecord(p, recordSlot);
    require(recInfo != null && recInfo.kind() == DartPoolValues.Kind.RECORD
        && recInfo.summary().contains("\"zhCn\"") && recInfo.summary().contains("null"),
        "Expected Record(\"zhCn\", null), got: " + recInfo);
    var preInfo = DartPoolValues.describeSlotRecord(p, prefixSlot);
    require(preInfo != null && preInfo.kind() == DartPoolValues.Kind.LIBRARY_PREFIX
        && preInfo.summary().contains("deferred_pkg"),
        "Expected LibraryPrefix deferred_pkg, got: " + preInfo);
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
