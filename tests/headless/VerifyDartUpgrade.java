import ghidart.analysis.DartStartupAnalyzer;
import ghidart.analysis.DartThreadAnalyzer;
import ghidart.snapshot.DartObjectFacts;
import ghidart.snapshot.DartObjectGraph;
import ghidart.snapshot.DartPoolValues;
import ghidra.app.script.GhidraScript;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.data.CategoryPath;
import ghidra.program.model.data.PointerTypedef;
import ghidra.program.model.data.Structure;
import ghidra.program.model.symbol.SourceType;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * End-to-end upgrade-vs-fresh verification on real Dart AOT binaries:
 * 1. Captures fresh DartStartupAnalyzer output (PP slot kinds, PP instruction XREF count,
 *    THR proved roles & DartThread fields, Closure.context type).
 * 2. Downgrades the program DB to simulate a pre-fix 0.6.x database (programPipeline=1,
 *    older enrichment versions, missing threadRoles, deleted PP XREFs, over-typed
 *    Closure.context, and USER_DEFINED renames on THR and PP slots).
 * 3. Runs DartStartupAnalyzer.added(...) (the automatic entry point) and verifies 100%
 *    parity with fresh import plus preservation of all USER_DEFINED edits.
 */
public class VerifyDartUpgrade extends GhidraScript {
  private static final List<String> ROLES = List.of(
      "stack_limit", "write_barrier_mask", "heap_base", "dispatch_table",
      "field_table_values", "shared_field_table_values", "null_object", "sentinel",
      "top", "end", "stack_overflow_stub", "stack_overflow_stub_alt",
      "write_barrier_entry", "array_write_barrier_entry");

  private static void require(boolean ok, String msg) {
    if (!ok) throw new AssertionError(msg);
  }

  @Override
  protected void run() throws Exception {
    var p = currentProgram;
    require(p.getOptions("ghidart").getInt("programPipeline", 0) == 2,
        "Fresh import must stamp programPipeline=2, got "
            + p.getOptions("ghidart").getInt("programPipeline", 0));

    // 1. Capture fresh baseline facts
    var freshKinds = countPoolSlotKinds(p);
    int freshPpXrefs = countAnalysisPpXrefs(p);
    var freshRoles = readRoles(p);
    int freshThreadFields = dartThreadFieldCount(p);
    String closureName = findClosureStructName(p);
    Structure closureDt = null;
    ghidra.program.model.data.DataTypeComponent freshCtxComp = null;
    String expectedTagged = null;
    if (closureName != null) {
      closureDt = (Structure) p.getDataTypeManager().getDataType(new CategoryPath("/Dart/L2/isolate"), closureName);
      freshCtxComp = findField(closureDt, "context");
      require(freshCtxComp != null && (freshCtxComp.getLength() == 4 || freshCtxComp.getLength() == 8),
          "Missing or invalid Closure.context");
      expectedTagged = "DartTagged" + (freshCtxComp.getLength() * 8);
      require(expectedTagged.equals(freshCtxComp.getDataType().getName()),
          "Fresh Closure.context must be " + expectedTagged + ", got: "
              + freshCtxComp.getDataType().getName());
    }

    println("FRESH_BASELINE kinds=" + freshKinds + " ppXrefs=" + freshPpXrefs
        + " thrRoles=" + freshRoles.size() + " thrFields=" + freshThreadFields
        + " closureContext=" + (freshCtxComp == null ? "variable-layout" : freshCtxComp.getDataType().getName()));

    int tdViewCount = freshKinds.getOrDefault("TYPED_DATA_VIEW", 0);
    int arrayCount = freshKinds.getOrDefault("ARRAY", 0);
    int immListCount = freshKinds.getOrDefault("IMMUTABLE_LIST", 0);
    println("SEMANTIC_COUNTS array=" + arrayCount + " immutableList=" + immListCount
        + " typedDataView=" + tdViewCount);

    // 2. Simulate pre-fix database state
    var gOpts = p.getOptions("ghidart");
    var l2Opts = p.getOptions("ghidart.L2");
    gOpts.setInt("programPipeline", 1);
    gOpts.removeOption("threadRoles");
    for (String scope : List.of("vm", "isolate")) {
      String prefix = "ghidart.L2." + scope + ".";
      if (l2Opts.getInt(prefix + "semanticFacts", 0) > 0) l2Opts.setInt(prefix + "semanticFacts", 5);
      if (l2Opts.getInt(prefix + "poolFacts", 0) > 0) l2Opts.setInt(prefix + "poolFacts", 1);
      if (l2Opts.getInt(prefix + "classTypes", 0) > 0) l2Opts.setInt(prefix + "classTypes", 6);
      if (l2Opts.getInt(prefix + "slotViews", 0) > 0) l2Opts.setInt(prefix + "slotViews", 5);
      if (l2Opts.getInt(prefix + "threadReferences", 0) > 0) l2Opts.setInt(prefix + "threadReferences", 7);
      if (l2Opts.getInt(prefix + "poolReferences", 0) > 0) l2Opts.setInt(prefix + "poolReferences", 7);
    }

    // Delete up to 25 ANALYSIS PP instruction READ/WRITE XREFs to simulate damage from old slotViews
    int deleted = deleteSomePpXrefs(p, 25);
    require(deleted > 0, "Expected to delete some PP XREFs to test recovery");
    require(countAnalysisPpXrefs(p) == freshPpXrefs - deleted, "Precondition: deleted PP XREFs");

    // Over-type Closure.context back to Context* ("Captured lexical Context")
    var contextName = findContextStructName(p);
    if (closureDt != null && freshCtxComp.getLength() == 8 && contextName != null) {
      var ctxStruct = (Structure) p.getDataTypeManager().getDataType(new CategoryPath("/Dart/L2/isolate"), contextName);
      var ctxPtr = new PointerTypedef("Tagged_" + ctxStruct.getName(), ctxStruct, 8, p.getDataTypeManager(), 1L);
      closureDt.replaceAtOffset(freshCtxComp.getOffset(), ctxPtr, 8, "context", "Captured lexical Context");
      require(!expectedTagged.equals(findField(closureDt, "context").getDataType().getName()),
          "Precondition: Closure.context downgraded to Context*");
    }

    // Add USER_DEFINED renames on THR:stack_limit and first PP slot
    Long stackLimitOff = freshRoles.get("stack_limit");
    require(stackLimitOff != null, "Expected stack_limit role");
    var thrSpace = p.getAddressFactory().getAddressSpace("THR");
    Address userThrAddr = thrSpace.getAddress(stackLimitOff);
    var thrSym = p.getSymbolTable().getPrimarySymbol(userThrAddr);
    require(thrSym != null, "Expected THR symbol at stack_limit");
    thrSym.setName("user_renamed_stack_limit", SourceType.USER_DEFINED);

    var ppBlock = p.getMemory().getBlock("DartSlots_PP");
    Address userPpAddr = ppBlock.getStart().add(0x10);
    var ppSym = p.getSymbolTable().getPrimarySymbol(userPpAddr);
    require(ppSym != null, "Expected PP symbol at +0x10");
    ppSym.setName("user_renamed_pp_slot0", SourceType.USER_DEFINED);

    // 3. Run the AUTOMATIC DartStartupAnalyzer.added(...) entry point!
    var log = new MessageLog();
    require(new DartStartupAnalyzer().added(p, new AddressSet(p.getMemory()), monitor, log),
        "DartStartupAnalyzer.added failed: " + log);

    // A forced refresh may have failed with the current version already stamped.
    String retry = "ghidart.L2.isolate.slotViews";
    l2Opts.setString(retry + ".error", "Interrupted view refresh");
    require(DartStartupAnalyzer.analyzeProgram(p, monitor, log), "Retry failed: " + log);
    require(l2Opts.getString(retry + ".error", null) == null, "Failed current view was not retried");

    // 4. Assert 100% parity with fresh import + user edits preserved!
    require(gOpts.getInt("programPipeline", 0) == 2, "Upgrade must advance programPipeline to 2");
    String rolesJson = gOpts.getString("threadRoles", "");
    require(rolesJson.contains("\"version\":2") && rolesJson.contains("\"sources\""),
        "Upgrade must populate v2 per-source threadRoles, got: " + rolesJson);

    var upgradedRoles = readRoles(p);
    require(upgradedRoles.equals(freshRoles),
        "Upgraded THR roles must match fresh import! fresh=" + freshRoles + " upgraded=" + upgradedRoles);
    int upgradedThreadFields = dartThreadFieldCount(p);
    require(upgradedThreadFields == freshThreadFields,
        "Upgraded DartThread field count must match fresh (" + freshThreadFields + "), got " + upgradedThreadFields);

    int upgradedPpXrefs = countAnalysisPpXrefs(p);
    require(upgradedPpXrefs == freshPpXrefs,
        "Upgrade must recover all deleted PP XREFs! fresh=" + freshPpXrefs + " upgraded=" + upgradedPpXrefs);

    var upgradedKinds = countPoolSlotKinds(p);
    require(upgradedKinds.equals(freshKinds),
        "Upgraded PP slot kinds must match fresh! fresh=" + freshKinds + " upgraded=" + upgradedKinds);

    if (closureDt != null) {
      var upgradedCtxComp = findField(closureDt, "context");
      require(upgradedCtxComp != null && expectedTagged.equals(upgradedCtxComp.getDataType().getName()),
          "Upgrade must repair Closure.context back to " + expectedTagged + ", got: "
              + (upgradedCtxComp == null ? "null" : upgradedCtxComp.getDataType().getName()));
    }

    var thrSymAfter = p.getSymbolTable().getPrimarySymbol(userThrAddr);
    require(thrSymAfter != null && "user_renamed_stack_limit".equals(thrSymAfter.getName())
        && thrSymAfter.getSource() == SourceType.USER_DEFINED,
        "Upgrade must preserve USER_DEFINED THR symbol");
    var ppSymAfter = p.getSymbolTable().getPrimarySymbol(userPpAddr);
    require(ppSymAfter != null && "user_renamed_pp_slot0".equals(ppSymAfter.getName())
        && ppSymAfter.getSource() == SourceType.USER_DEFINED,
        "Upgrade must preserve USER_DEFINED PP symbol");

    println("END_TO_END_UPGRADE_PASS ppXrefs=" + upgradedPpXrefs
        + " thrRoles=" + upgradedRoles.size() + " kinds=" + upgradedKinds.size());
  }

  private static Map<String, Integer> countPoolSlotKinds(ghidra.program.model.listing.Program p) {
    var counts = new TreeMap<String, Integer>();
    var ctx = DartObjectFacts.open(p);
    var map = p.getUsrPropertyManager().getStringPropertyMap(DartObjectGraph.FACTS);
    var iter = map.getPropertyIterator();
    while (iter.hasNext()) {
      Address a = iter.next();
      if (!ctx.hasPoolRef(a)) continue;
      var info = DartPoolValues.describeSlotRecord(ctx, a);
      String k = info == null ? "NULL" : info.kind().name();
      counts.merge(k, 1, Integer::sum);
    }
    return counts;
  }

  private static int countAnalysisPpXrefs(ghidra.program.model.listing.Program p) {
    var block = p.getMemory().getBlock("DartSlots_PP");
    if (block == null) return 0;
    var range = new AddressSet(block.getStart(), block.getEnd());
    var refs = p.getReferenceManager();
    var iter = refs.getReferenceDestinationIterator(range, true);
    int n = 0;
    while (iter.hasNext()) {
      for (var ref : refs.getReferencesTo(iter.next())) {
        if (ref.getSource() == SourceType.ANALYSIS
            && (ref.getReferenceType().isRead() || ref.getReferenceType().isWrite())) {
          n++;
        }
      }
    }
    return n;
  }

  private static int deleteSomePpXrefs(ghidra.program.model.listing.Program p, int limit) {
    var block = p.getMemory().getBlock("DartSlots_PP");
    if (block == null) return 0;
    var range = new AddressSet(block.getStart(), block.getEnd());
    var refs = p.getReferenceManager();
    var iter = refs.getReferenceDestinationIterator(range, true);
    int deleted = 0;
    while (iter.hasNext() && deleted < limit) {
      for (var ref : refs.getReferencesTo(iter.next())) {
        if (deleted >= limit) break;
        if (ref.getSource() == SourceType.ANALYSIS
            && (ref.getReferenceType().isRead() || ref.getReferenceType().isWrite())) {
          refs.delete(ref);
          deleted++;
        }
      }
    }
    return deleted;
  }

  private static Map<String, Long> readRoles(ghidra.program.model.listing.Program p) {
    var out = new LinkedHashMap<String, Long>();
    for (String role : ROLES) {
      long off = DartThreadAnalyzer.provedThreadOffset(p, role);
      if (off >= 0) out.put(role, off);
    }
    return out;
  }

  private static int dartThreadFieldCount(ghidra.program.model.listing.Program p) {
    var dt = p.getDataTypeManager().getDataType(new CategoryPath("/Dart"), "DartThread");
    return dt instanceof Structure s ? s.getDefinedComponents().length : -1;
  }

  private static String findClosureStructName(ghidra.program.model.listing.Program p) {
    var cat = p.getDataTypeManager().getCategory(new CategoryPath("/Dart/L2/isolate"));
    if (cat == null) return null;
    for (var dt : cat.getDataTypes()) {
      if (dt instanceof Structure && dt.getDescription() != null
          && dt.getDescription().contains("UntaggedClosure")) return dt.getName();
    }
    return null;
  }

  private static String findContextStructName(ghidra.program.model.listing.Program p) {
    var cat = p.getDataTypeManager().getCategory(new CategoryPath("/Dart/L2/isolate"));
    if (cat == null) return null;
    for (var dt : cat.getDataTypes()) {
      if (dt instanceof Structure && dt.getDescription() != null
          && dt.getDescription().contains("UntaggedContext")) return dt.getName();
    }
    return null;
  }

  private static ghidra.program.model.data.DataTypeComponent findField(Structure s, String name) {
    for (var c : s.getDefinedComponents()) {
      if (name.equals(c.getFieldName())) return c;
    }
    return null;
  }
}
