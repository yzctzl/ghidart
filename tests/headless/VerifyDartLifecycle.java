import ghidart.analysis.DartConstantPool;
import ghidart.analysis.DartFunctionAnalyzer;
import ghidart.analysis.DartPoolReferences;
import ghidart.analysis.DartThreadAnalyzer;
import ghidart.analysis.DartValueAnalyzer;
import ghidart.listing.DartSlotViews;
import ghidart.snapshot.DartClusterParser;
import ghidart.snapshot.DartObjectGraph;
import ghidart.snapshot.DartPoolValues;
import ghidart.snapshot.DartSnapshotAnalyzer;
import ghidart.snapshot.DartSnapshotHeader;
import ghidart.snapshot.DartVersionProfile;
import ghidra.app.script.GhidraScript;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.data.CategoryPath;
import ghidra.program.model.data.Structure;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.util.StringPropertyMap;
import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Correctness and database-lifecycle regression tests.
 *
 * <p>Verifies invariants that must never silently regress:
 * <ol>
 *   <li>User edits to EOL comments never alter object semantics or CPOOLREF lifting.</li>
 *   <li>Mutable {@code Array} is never mislabeled as {@code ImmutableList}/{@code ConstList},
 *       and {@code TypedDataView} is separated from owned {@code TypedData}.</li>
 *   <li>Re-running {@code DartSlotViews.publishPools} never drops existing PP instruction XREFs
 *       or user-defined edits.</li>
 *   <li>Proved THR roles are stored structurally (renaming a THR symbol does not break analysis,
 *       and conflicting evidence revokes stale roles cleanly).</li>
 *   <li>Post-call-override decompilation publishes {@code facts} and {@code semantics} from the
 *       same final {@code HighFunction}.</li>
 * </ol>
 */
public class VerifyDartLifecycle extends GhidraScript {
  private static void require(boolean ok, String reason) {
    if (!ok) throw new AssertionError(reason);
  }

  @Override
  public void run() throws Exception {
    var p = currentProgram;
    var code = p.getMemory().createInitializedBlock("managed", toAddr(0x1000), 0x1000, (byte) 0, monitor, false);
    code.setExecute(true);
    var anchor = p.getAddressFactory().getAddressSpace("OTHER").getAddress(0x200000000L);
    p.getMemory().createInitializedBlock("DartObjects_isolate", anchor, 0x400, (byte) 0, monitor, false)
        .setArtificial(true);
    var facts = p.getUsrPropertyManager().createStringPropertyMap(DartObjectGraph.FACTS);

    var profile = DartVersionProfile.forVersion("3.11.5");
    var cids = profile.cids;
    p.getOptions("ghidart.L2").setString("ghidart.L2.isolate.cids", cidJson(cids));

    testEolCommentsDoNotDriveSemantics(p, facts, anchor, cids);
    testArrayAndTypedDataMutability(p, facts, anchor, cids);
    testPublishPoolsPreservesInstructionXrefs(p, anchor, profile);
    testThreadRolesDecoupledFromSymbolsAndRevokedOnConflict(p);
    testValueAnalyzerPass2Consistency(p, facts, anchor);
    testSemanticFactsBackfillsTypeClassRef(p, facts, anchor, profile);

    println("LIFECYCLE_PASS eol-independence, array/typeddata, pp-xref-preserve, thr-roles, pass2-consistency, typeClassRef-backfill");
  }

  private void testEolCommentsDoNotDriveSemantics(Program p, StringPropertyMap facts, Address anchor,
      ghidart.snapshot.DartClassId.Table cids) {
    // 1. Real Double (cid=doubleCid, scalar=IEEE-754 bits for 3.14159):
    //    Editing its EOL comment must NOT change Kind.DOUBLE or CPOOLREF lifting.
    long piBits = Double.doubleToRawLongBits(3.14159);
    Address dblRec = anchor.add(10 * 8L);
    Address dblSlot = anchor.add(11 * 8L);
    facts.add(dblRec, "{\"serialized\":{\"refId\":10,\"cid\":" + cids.doubleCid
        + ",\"references\":[],\"scalars\":[" + piBits + "],\"dataOffset\":-1,\"dataLength\":0}}");
    facts.add(dblSlot, "{\"poolRef\":1,\"index\":0,\"bits\":17,\"kind\":\"TAGGED\","
        + "\"refId\":10,\"imm\":0,\"stableTaggedBits\":17}");
    DartObjectGraph.link(p, dblSlot, dblRec, RefType.DATA);
    p.getListing().setComment(dblRec, CommentType.EOL, "user edited note");

    var dblInfo = DartPoolValues.describeSlotRecord(p, dblSlot);
    require(dblInfo != null && dblInfo.kind() == DartPoolValues.Kind.DOUBLE
        && "Double 3.14159".equals(dblInfo.summary())
        && "Double(3.14159)".equals(dblInfo.decompilerToken()),
        "Double must resolve from structured bits even after EOL comment edit: " + dblInfo);
    var dblEv = DartConstantPool.evidence(p, dblSlot);
    require(dblEv.liftable() && "Double(3.14159)".equals(dblEv.value()),
        "Double CPOOLREF evidence must survive EOL edit: " + dblEv);

    // 2. Unknown object with forged "Dart serialized double 9.99" EOL comment:
    //    Display comments MUST NEVER fabricate Kind.DOUBLE or liftable CPOOLREF.
    Address fakeDblRec = anchor.add(12 * 8L);
    Address fakeDblSlot = anchor.add(13 * 8L);
    facts.add(fakeDblRec, "{\"serialized\":{\"refId\":12,\"cid\":9999,\"references\":[],\"scalars\":[]}}");
    facts.add(fakeDblSlot, "{\"poolRef\":1,\"index\":1,\"bits\":17,\"kind\":\"TAGGED\","
        + "\"refId\":12,\"imm\":0,\"stableTaggedBits\":17}");
    DartObjectGraph.link(p, fakeDblSlot, fakeDblRec, RefType.DATA);
    p.getListing().setComment(fakeDblRec, CommentType.EOL, "Dart serialized double 9.99");

    var fakeDblInfo = DartPoolValues.describeSlotRecord(p, fakeDblSlot);
    require(fakeDblInfo != null && fakeDblInfo.kind() == DartPoolValues.Kind.UNKNOWN,
        "EOL comment must NOT turn unknown object into DOUBLE: " + fakeDblInfo);
    require(!DartConstantPool.evidence(p, fakeDblSlot).liftable(),
        "EOL-comment-only object must NOT be lifted by DartConstantPool");

    // 3. Unknown object with forged "Dart serialized Smi 42" EOL comment:
    Address fakeSmiRec = anchor.add(14 * 8L);
    Address fakeSmiSlot = anchor.add(15 * 8L);
    facts.add(fakeSmiRec, "{\"serialized\":{\"refId\":14,\"cid\":9998,\"references\":[],\"scalars\":[]}}");
    facts.add(fakeSmiSlot, "{\"poolRef\":1,\"index\":2,\"bits\":17,\"kind\":\"TAGGED\","
        + "\"refId\":14,\"imm\":0,\"stableTaggedBits\":17}");
    DartObjectGraph.link(p, fakeSmiSlot, fakeSmiRec, RefType.DATA);
    p.getListing().setComment(fakeSmiRec, CommentType.EOL, "Dart serialized Smi 42");

    var fakeSmiInfo = DartPoolValues.describeSlotRecord(p, fakeSmiSlot);
    require(fakeSmiInfo != null && fakeSmiInfo.kind() == DartPoolValues.Kind.UNKNOWN,
        "EOL comment must NOT turn unknown object into SMI: " + fakeSmiInfo);

    // 4. Structured baseRole and explicit patchable flag must NOT depend on display-name prefixes:
    Address baseRec = anchor.add(42 * 8L);
    Address baseSlot = anchor.add(43 * 8L);
    facts.add(baseRec, "{\"baseRole\":\"true\"}");
    DartObjectGraph.name(p, baseRec, "renamed display text without prefix");
    facts.add(baseSlot, "{\"poolRef\":1,\"index\":12,\"bits\":17,\"kind\":\"TAGGED\","
        + "\"refId\":42,\"imm\":0,\"stableTaggedBits\":17,\"patchable\":false}");
    DartObjectGraph.link(p, baseSlot, baseRec, RefType.DATA);
    var baseInfo = DartPoolValues.describeSlotRecord(p, baseSlot);
    require(baseInfo != null && baseInfo.kind() == DartPoolValues.Kind.BASE_OBJECT
        && "Dart::true".equals(baseInfo.decompilerToken()) && !baseInfo.patchable(),
        "Structured baseRole must win regardless of display name: " + baseInfo);

    // Explicit patchable=true must prevent lifting even when bits==stableTaggedBits.
    Address patchSlot = anchor.add(44 * 8L);
    facts.add(patchSlot, "{\"poolRef\":1,\"index\":13,\"bits\":17,\"kind\":\"TAGGED\","
        + "\"refId\":42,\"imm\":0,\"stableTaggedBits\":17,\"patchable\":true}");
    DartObjectGraph.link(p, patchSlot, baseRec, RefType.DATA);
    var patchInfo = DartPoolValues.describeSlotRecord(p, patchSlot);
    require(patchInfo != null && patchInfo.patchable() && !patchInfo.stable()
        && !DartConstantPool.evidence(p, patchSlot).liftable(),
        "Explicit patchable=true must disable lifting: " + patchInfo);
  }

  private void testArrayAndTypedDataMutability(Program p, StringPropertyMap facts, Address anchor,
      ghidart.snapshot.DartClassId.Table cids) {
    Address nullRec = anchor.add(1 * 8L);
    DartObjectGraph.name(p, nullRec, "BaseObjects::null");
    Address elemStr = anchor.add(16 * 8L);
    facts.add(elemStr, "{\"inheritedString\":{\"value\":\"item\"}}");

    // 1. ImmutableArray (kImmutableArrayCid) -> ImmutableList[2] / ConstList[2]
    Address immArrRec = anchor.add(17 * 8L);
    Address immArrSlot = anchor.add(18 * 8L);
    facts.add(immArrRec, "{\"serialized\":{\"refId\":17,\"cid\":" + cids.immutableArray
        + ",\"references\":[1,16,1],\"scalars\":[2,-1]}}");
    facts.add(immArrSlot, "{\"poolRef\":1,\"index\":3,\"bits\":17,\"kind\":\"TAGGED\","
        + "\"refId\":17,\"imm\":0,\"stableTaggedBits\":17}");
    DartObjectGraph.link(p, immArrSlot, immArrRec, RefType.DATA);

    var immInfo = DartPoolValues.describeSlotRecord(p, immArrSlot);
    require(immInfo != null && immInfo.kind() == DartPoolValues.Kind.IMMUTABLE_LIST
        && immInfo.summary().startsWith("ImmutableList[2]")
        && immInfo.decompilerToken() != null && immInfo.decompilerToken().startsWith("ConstList[2]"),
        "Expected ImmutableList[2]/ConstList[2], got: " + immInfo);

    // 2. Mutable Array (kArrayCid) -> NEVER ImmutableList or ConstList!
    Address mutArrRec = anchor.add(19 * 8L);
    Address mutArrSlot = anchor.add(20 * 8L);
    facts.add(mutArrRec, "{\"serialized\":{\"refId\":19,\"cid\":" + cids.array
        + ",\"references\":[1,16,1],\"scalars\":[2,-1]}}");
    facts.add(mutArrSlot, "{\"poolRef\":1,\"index\":4,\"bits\":17,\"kind\":\"TAGGED\","
        + "\"refId\":19,\"imm\":0,\"stableTaggedBits\":17}");
    DartObjectGraph.link(p, mutArrSlot, mutArrRec, RefType.DATA);

    var mutInfo = DartPoolValues.describeSlotRecord(p, mutArrSlot);
    require(mutInfo != null && mutInfo.kind() == DartPoolValues.Kind.ARRAY
        && mutInfo.summary().startsWith("Array[2]")
        && !mutInfo.summary().contains("ImmutableList")
        && (mutInfo.decompilerToken() == null || !mutInfo.decompilerToken().contains("ConstList")),
        "Mutable Array must resolve as Kind.ARRAY, never ImmutableList/ConstList: " + mutInfo);

    // 3. Owned TypedData vs TypedDataView (stride +1 and byteDataViewCid)
    Address ownedTdRec = anchor.add(21 * 8L);
    Address ownedTdSlot = anchor.add(22 * 8L);
    facts.add(ownedTdRec, "{\"serialized\":{\"refId\":21,\"cid\":" + cids.typedDataInt8ArrayCid
        + ",\"references\":[],\"scalars\":[8,1,-1],\"dataOffset\":32,\"dataLength\":8}}");
    DartObjectGraph.link(p, ownedTdRec, toAddr(0x1020), RefType.DATA);
    facts.add(ownedTdSlot, "{\"poolRef\":1,\"index\":5,\"bits\":17,\"kind\":\"TAGGED\","
        + "\"refId\":21,\"imm\":0,\"stableTaggedBits\":17}");
    DartObjectGraph.link(p, ownedTdSlot, ownedTdRec, RefType.DATA);

    var ownedTdInfo = DartPoolValues.describeSlotRecord(p, ownedTdSlot);
    require(ownedTdInfo != null && ownedTdInfo.kind() == DartPoolValues.Kind.TYPED_DATA
        && toAddr(0x1020).equals(ownedTdInfo.fileTarget()),
        "Owned TypedData must resolve to Kind.TYPED_DATA with fileTarget: " + ownedTdInfo);

    // Realistic SDK TypedDataView layout: 3 refs [length_smi, typed_data, offset_in_bytes_smi].
    // Include scalars:[1] (pre-canonical-split canonical flag) to prove scalars[0] is NEVER misread as length.
    Address smi4Rec = anchor.add(27 * 8L);
    Address smi8Rec = anchor.add(28 * 8L);
    Address smi0Rec = anchor.add(29 * 8L);
    facts.add(smi4Rec, "{\"integer\":4}");
    facts.add(smi8Rec, "{\"integer\":8}");
    facts.add(smi0Rec, "{\"integer\":0}");

    Address viewRec = anchor.add(23 * 8L);
    Address viewSlot = anchor.add(24 * 8L);
    facts.add(viewRec, "{\"serialized\":{\"refId\":23,\"cid\":" + (cids.typedDataInt8ArrayCid + 1)
        + ",\"references\":[28,21,27],\"scalars\":[1]}}");
    facts.add(viewSlot, "{\"poolRef\":1,\"index\":6,\"bits\":17,\"kind\":\"TAGGED\","
        + "\"refId\":23,\"imm\":0,\"stableTaggedBits\":17}");
    DartObjectGraph.link(p, viewSlot, viewRec, RefType.DATA);

    var viewInfo = DartPoolValues.describeSlotRecord(p, viewSlot);
    require(viewInfo != null && viewInfo.kind() == DartPoolValues.Kind.TYPED_DATA_VIEW
        && "TypedDataView[8, +4B]".equals(viewInfo.summary()) && viewInfo.fileTarget() == null,
        "TypedDataView must decode length/offset from refs[0]/refs[2], not scalars[0]: " + viewInfo);

    Address byteDataViewRec = anchor.add(25 * 8L);
    Address byteDataViewSlot = anchor.add(26 * 8L);
    facts.add(byteDataViewRec, "{\"serialized\":{\"refId\":25,\"cid\":" + cids.byteDataViewCid
        + ",\"references\":[27,21,29],\"scalars\":[0]}}");
    facts.add(byteDataViewSlot, "{\"poolRef\":1,\"index\":7,\"bits\":17,\"kind\":\"TAGGED\","
        + "\"refId\":25,\"imm\":0,\"stableTaggedBits\":17}");
    DartObjectGraph.link(p, byteDataViewSlot, byteDataViewRec, RefType.DATA);

    var bdvInfo = DartPoolValues.describeSlotRecord(p, byteDataViewSlot);
    require(bdvInfo != null && bdvInfo.kind() == DartPoolValues.Kind.TYPED_DATA_VIEW
        && "TypedDataView[4]".equals(bdvInfo.summary()) && bdvInfo.fileTarget() == null,
        "ByteDataView must decode length from refs[0], not scalars[0]: " + bdvInfo);
  }

  private void testPublishPoolsPreservesInstructionXrefs(Program p, Address anchor,
      DartVersionProfile profile) throws Exception {
    // Build minimal synthetic isolate Result with 1 global pool (poolRef=1, 2 entries).
    var header = syntheticHeader(profile, 0, 1);
    var poolCluster = new DartClusterParser.ClusterMeta(0, profile.cids.objectPool, false, false, 1, 0);
    poolCluster.count = 1;
    poolCluster.stopRef = 2;
    var poolObj = new DartClusterParser.ObjectData(1, profile.cids.objectPool, new int[0], new long[0], -1, 0);
    var entry0 = new DartClusterParser.PoolEntry(1, 0, 0x11, DartClusterParser.PoolEntryKind.IMMEDIATE, 0, 0x1234L);
    var entry1 = new DartClusterParser.PoolEntry(1, 1, 0x11, DartClusterParser.PoolEntryKind.IMMEDIATE, 0, 0x5678L);
    var roots = new DartClusterParser.RootData(
        Map.of("object_store.global_object_pool", 1), new int[0], new int[0], 0, new long[0], 0);
    var result = new DartClusterParser.Result(header, profile, List.of(poolCluster), List.of(poolObj),
        Map.of(), List.of(), List.of(), List.of(), List.of(), List.of(), List.of(), List.of(),
        List.of(entry0, entry1), Map.of(), 0, 0, roots, 1, List.of(), null);

    var source = new DartPoolReferences.Source() {
      @Override public String scope() { return "isolate"; }
      @Override public DartClusterParser.Result objects() { return result; }
      @Override public List<DartPoolReferences.Range> ranges() { return List.of(); }
      @Override public Map<Integer, Address> fileTargets(Program program) { return Map.of(); }
    };

    // Initial publishPools creates PP overlay + slot labels.
    DartSlotViews.publishPools(p, source.scope(), source.objects(), anchor, monitor);
    var ppSpace = p.getAddressFactory().getAddressSpace("PP");
    Address pp0 = ppSpace.getAddress(0x10);
    Address pp1 = ppSpace.getAddress(0x18);

    // Simulate poolReferences having linked an ANALYSIS READ XREF from 0x1000 -> PP:0x10,
    // plus a user-defined label and user-defined READ ref on PP:0x18.
    var refs = p.getReferenceManager();
    refs.addMemoryReference(toAddr(0x1000), pp0, RefType.READ, SourceType.ANALYSIS, 1);
    refs.addMemoryReference(toAddr(0x1000), pp1, RefType.READ, SourceType.USER_DEFINED, 1);
    var sym1 = p.getSymbolTable().getPrimarySymbol(pp1);
    require(sym1 != null, "Expected PP:0x18 primary symbol");
    sym1.setName("user_named_slot", SourceType.USER_DEFINED);

    // Simulate slotViews upgrade rerun while poolReferences stays at same version (skipped).
    DartSlotViews.publishPools(p, source.scope(), source.objects(), anchor, monitor);

    require(refs.getReference(toAddr(0x1000), pp0, 1) != null,
        "Re-running publishPools MUST NOT drop existing ANALYSIS PP instruction READ XREFs");
    require(refs.getReference(toAddr(0x1000), pp1, 1) != null,
        "Re-running publishPools MUST preserve USER_DEFINED PP references");
    var sym1After = p.getSymbolTable().getPrimarySymbol(pp1);
    require(sym1After != null && "user_named_slot".equals(sym1After.getName())
        && sym1After.getSource() == SourceType.USER_DEFINED,
        "Re-running publishPools MUST preserve USER_DEFINED slot symbol names");
  }

  private void testThreadRolesDecoupledFromSymbolsAndRevokedOnConflict(Program p) throws Exception {
    // f1: proves stack_limit at THR+0x38, stack_overflow_stub at THR+0x240, write_barrier_mask at THR+0x50.
    // fNoThr: clean function with zero THR accesses (for testing conflict clearance and disappearance).
    var fGuard = discover(0x1100, "554889e5493b663876054889f85dc341ff9640020000ebf2");
    var fBarrier1 = discover(0x1140,
        "554889e5448a5fff41c1eb0245235e50448458ff740741ff96a00500004889f85dc3");
    var fNoThr = discover(0x11c0, "554889e54889f85dc3");
    var region1 = fGuard.getBody().union(fBarrier1.getBody());
    DartThreadAnalyzer.publishThreadAccesses(p, "src:r1", region1, monitor);

    require(DartThreadAnalyzer.provedThreadOffset(p, "stack_limit") == 0x38,
        "Initial stack_limit offset must be 0x38");
    require(DartThreadAnalyzer.provedThreadOffset(p, "write_barrier_mask") == 0x50,
        "Initial write_barrier_mask offset must be 0x50");

    // 0. Arbitrary ANALYSIS symbol in DartSlots_THR must NEVER drive provedThreadOffset;
    // only IMPORTED (b4a) symbols are allowed as fallback when unproved.
    var thrSpace = p.getAddressFactory().getAddressSpace("THR");
    var thrOwner = DartSlotViews.exportedOwner(p, "DartThread");
    var fakeAnalysisSym = p.getSymbolTable().createLabel(
        thrSpace.getAddress(0x90), "heap_base", thrOwner, SourceType.ANALYSIS);
    require(DartThreadAnalyzer.provedThreadOffset(p, "heap_base") == -1,
        "Arbitrary ANALYSIS symbol heap_base must NOT drive provedThreadOffset");
    fakeAnalysisSym.delete();
    var importedSym = p.getSymbolTable().createLabel(
        thrSpace.getAddress(0x98), "heap_base", thrOwner, SourceType.IMPORTED);
    require(DartThreadAnalyzer.provedThreadOffset(p, "heap_base") == 0x98,
        "IMPORTED (b4a) THR symbol must be honored as fallback");
    importedSym.delete();

    // 1. User renames THR:0x38 symbol to a custom name.
    Address limitAddr = thrSpace.getAddress(0x38);
    var limitSym = p.getSymbolTable().getPrimarySymbol(limitAddr);
    require(limitSym != null, "Expected symbol at THR:0x38");
    limitSym.setName("user_custom_limit", SourceType.USER_DEFINED);

    require(DartThreadAnalyzer.provedThreadOffset(p, "stack_limit") == 0x38,
        "Renamed THR symbol must NOT break provedThreadOffset(\"stack_limit\")");
    // Record top/end pointers too and verify all 64-bit pointer roles in DartThread have length 8.
    DartThreadAnalyzer.recordProvedThreadRole(p, "src:r1", "top", 0x60);
    DartThreadAnalyzer.recordProvedThreadRole(p, "src:r1", "end", 0x68);
    DartThreadAnalyzer.publishThreadStruct(p, 0x600);
    var dt = p.getDataTypeManager().getDataType(new CategoryPath("/Dart"), "DartThread");
    require(dt instanceof Structure s
        && s.getComponentAt(0x38) != null && "stack_limit".equals(s.getComponentAt(0x38).getFieldName())
        && s.getComponentAt(0x38).getLength() == 8
        && s.getComponentAt(0x60) != null && "top".equals(s.getComponentAt(0x60).getFieldName())
        && s.getComponentAt(0x60).getLength() == 8
        && s.getComponentAt(0x68) != null && "end".equals(s.getComponentAt(0x68).getFieldName())
        && s.getComponentAt(0x68).getLength() == 8,
        "DartThread stack_limit/top/end must be 8-byte pointers on 64-bit");

    // Legacy operand-level ANALYSIS THR reference must migrate to opIndex=-1 on re-analysis,
    // while a USER_DEFINED operand-level reference must be preserved without duplication.
    Address cmpSite = toAddr(0x1104);
    var refs = p.getReferenceManager();
    var origThrRef = refs.getReference(cmpSite, limitAddr, -1);
    require(origThrRef != null, "Expected mnemonic THR ref at 0x1104");
    refs.delete(origThrRef);
    refs.addMemoryReference(cmpSite, limitAddr, RefType.READ, SourceType.ANALYSIS, 1);
    DartThreadAnalyzer.publishThreadAccesses(p, "src:r1", region1, monitor);
    require(refs.getReference(cmpSite, limitAddr, -1) != null
        && refs.getReference(cmpSite, limitAddr, 1) == null,
        "Legacy ANALYSIS operand THR ref must migrate to opIndex=-1");

    var migratedRef = refs.getReference(cmpSite, limitAddr, -1);
    refs.delete(migratedRef);
    refs.addMemoryReference(cmpSite, limitAddr, RefType.READ, SourceType.USER_DEFINED, 1);
    DartThreadAnalyzer.publishThreadAccesses(p, "src:r1", region1, monitor);
    require(refs.getReference(cmpSite, limitAddr, 1) != null
        && refs.getReference(cmpSite, limitAddr, 1).getSource() == SourceType.USER_DEFINED
        && refs.getReference(cmpSite, limitAddr, -1) == null,
        "USER_DEFINED operand THR ref must be preserved without adding a duplicate mnemonic ref");
    refs.delete(refs.getReference(cmpSite, limitAddr, 1));
    DartThreadAnalyzer.publishThreadAccesses(p, "src:r1", region1, monitor);

    var limitSymAfter = p.getSymbolTable().getPrimarySymbol(limitAddr);
    require(limitSymAfter != null && "user_custom_limit".equals(limitSymAfter.getName()),
        "Re-running publishThreadAccesses must preserve USER_DEFINED THR symbol");

    // 2. Conflicting evidence for write_barrier_mask (THR+0x58 vs THR+0x50) must REVOKE stale role.
    var fBarrierConflict = discover(0x1180,
        "554889e5448a5fff41c1eb0245235e58448458ff740741ff96a00500004889f85dc3");
    DartThreadAnalyzer.publishThreadAccesses(p, "src:r2", fBarrierConflict.getBody(), monitor);

    require(DartThreadAnalyzer.provedThreadOffset(p, "write_barrier_mask") == -1,
        "Conflicting write_barrier_mask offsets (0x50 vs 0x58) must revoke the proved role");
    var oldMaskSym = p.getSymbolTable().getPrimarySymbol(thrSpace.getAddress(0x50));
    require(oldMaskSym != null && !"write_barrier_mask".equals(oldMaskSym.getName()),
        "Stale ANALYSIS symbol write_barrier_mask at THR:0x50 must be revoked on conflict, got: "
            + (oldMaskSym == null ? "null" : oldMaskSym.getName()));
    var dtConflict = p.getDataTypeManager().getDataType(new CategoryPath("/Dart"), "DartThread");
    require(dtConflict instanceof Structure sc
        && (sc.getComponentAt(0x50) == null || !"write_barrier_mask".equals(sc.getComponentAt(0x50).getFieldName())),
        "DartThread struct must drop write_barrier_mask while conflicted");

    // 3. Clearing the conflicting source must AUTOMATICALLY recover write_barrier_mask & symbol & struct.
    DartThreadAnalyzer.publishThreadAccesses(p, "src:r2", fNoThr.getBody(), monitor);
    require(DartThreadAnalyzer.provedThreadOffset(p, "write_barrier_mask") == 0x50,
        "Clearing conflicting source must recover write_barrier_mask at 0x50");
    var recoveredMaskSym = p.getSymbolTable().getPrimarySymbol(thrSpace.getAddress(0x50));
    require(recoveredMaskSym != null && "write_barrier_mask".equals(recoveredMaskSym.getName()),
        "Clearing conflict must restore ANALYSIS symbol write_barrier_mask at THR:0x50, got: "
            + (recoveredMaskSym == null ? "null" : recoveredMaskSym.getName()));
    var dtRecovered = p.getDataTypeManager().getDataType(new CategoryPath("/Dart"), "DartThread");
    require(dtRecovered instanceof Structure sr && sr.getComponentAt(0x50) != null
        && "write_barrier_mask".equals(sr.getComponentAt(0x50).getFieldName()),
        "DartThread struct must restore write_barrier_mask after conflict resolves");

    // 4. Disappearing ALL remaining evidence must clear /Dart/DartThread to zero defined fields.
    DartThreadAnalyzer.publishThreadAccesses(p, "src:r1", fNoThr.getBody(), monitor);
    require(DartThreadAnalyzer.provedThreadOffset(p, "stack_limit") == -1
        && DartThreadAnalyzer.provedThreadOffset(p, "write_barrier_mask") == -1,
        "Removing all evidence sources must revoke every proved role");
    var dtCleared = p.getDataTypeManager().getDataType(new CategoryPath("/Dart"), "DartThread");
    require(dtCleared instanceof Structure sEmpty && sEmpty.getDefinedComponents().length == 0,
        "Revoking the last proved THR role must clear stale /Dart/DartThread fields");
  }

  private void testValueAnalyzerPass2Consistency(Program p, StringPropertyMap facts, Address anchor)
      throws Exception {
    p.getOptions("ghidart.L2").setInt("isolate.cidBits", 20);
    // callee at 0x1400: push rbp; mov rbp,rsp; mov rax,rdi; pop rbp; ret
    var callee = discover(0x1400, "554889e54889f85dc3");
    callee.setName("gdt_unique_target", SourceType.ANALYSIS);

    // caller at 0x1420:
    //   0x1420: push rbp; mov rbp,rsp        (55 48 89 e5)
    //   0x1424: mov rdi, [r15+0x17]          (49 8b 7f 17) -> stable PP instance (cid=500)
    //   0x1428: mov ecx, [rdi-1]             (8b 4f ff)    -> tags word
    //   0x142b: shr ecx, 12                  (c1 e9 0c)    -> 20-bit CID = 500
    //   0x142e: mov rax, [r14+0x80]          (49 8b 86 80 00 00 00)
    //   0x1435: call [rax + rcx*8]           (ff 14 c8)    -> GDT dispatch index 16 + 500 = 516
    //   0x1438: pop rbp; ret                 (5d c3)
    var caller = discover(0x1420, "554889e5498b7f178b4fffc1e90c498b8680000000ff14c85dc3");

    // Class (cid=500, ref #30), Instance (cid=500, ref #31), stable PP slot (ref #32)
    Address clsRec = anchor.add(30 * 8L);
    Address instRec = anchor.add(31 * 8L);
    Address ppSlotRec = anchor.add(32 * 8L);
    facts.add(clsRec, "{\"kind\":\"Class\",\"object\":{\"refId\":30,\"classId\":500,\"unboxedFields\":0},"
        + "\"layout\":{\"word\":8,\"size\":16,\"parentRef\":0}}");
    facts.add(instRec, "{\"serialized\":{\"refId\":31,\"cid\":500}}");
    facts.add(ppSlotRec, "{\"poolRef\":1,\"index\":10,\"bits\":17,\"kind\":\"TAGGED\","
        + "\"refId\":31,\"imm\":0,\"stableTaggedBits\":17}");
    DartObjectGraph.link(p, ppSlotRec, instRec, RefType.DATA);
    DartObjectGraph.link(p, toAddr(0x1424), ppSlotRec, RefType.READ);

    // Publish DispatchCodeIndex slot 516 (= 16 + 500) -> 0x1400
    Address dispatchRec = anchor.add(40 * 8L);
    facts.add(dispatchRec, "{\"kind\":\"DispatchCodeIndex\",\"index\":516,\"name\":\"dispatch[516]\","
        + "\"value\":1,\"target\":\"" + callee.getEntryPoint() + "\"}");

    var log = new MessageLog();
    require(new DartValueAnalyzer().added(p, new AddressSet(caller.getEntryPoint()), monitor, log),
        log.toString());

    boolean hasOverride = false;
    boolean leakedComputedCall = false;
    for (var ref : p.getReferenceManager().getReferencesFrom(toAddr(0x1435))) {
      if (ref.getReferenceType() == RefType.CALL_OVERRIDE_UNCONDITIONAL
          && ref.getToAddress().equals(callee.getEntryPoint())) {
        hasOverride = true;
      } else if (ref.getReferenceType() == RefType.COMPUTED_CALL) {
        leakedComputedCall = true;
      }
    }
    require(hasOverride, "Expected CALL_OVERRIDE_UNCONDITIONAL at 0x1435 -> 0x1400; log=" + log);
    require(!leakedComputedCall, "Pass-1 COMPUTED_CALL must not leak alongside Pass-2 CALL_OVERRIDE");

    // Saved facts.calls() MUST come from the Pass-2 post-override HighFunction (direct CALL to 0x1400),
    // NOT stale Pass-1 CALLIND!
    var saved = DartValueAnalyzer.savedValues(p, caller);
    var callTarget = saved.calls().stream()
        .filter(c -> c.site().equals(toAddr(0x1435).toString()) && c.input() == -1)
        .findFirst().orElse(null);
    require(callTarget != null && callTarget.expression().contains("00001400"),
        "Published CallInput must reflect Pass-2 post-override direct call to 0x1400, got: " + callTarget);

    // Negative: identical caller loading from an EXPLICIT patchable=true PP slot (even with
    // bits == stableTaggedBits) must NOT propagate receiver type or install a GDT call override.
    var callerPatchable = discover(0x1460, "554889e5498b7f1f8b4fffc1e90c498b8680000000ff14c85dc3");
    Address patchableSlotRec = anchor.add(33 * 8L);
    facts.add(patchableSlotRec, "{\"poolRef\":1,\"index\":11,\"bits\":17,\"kind\":\"TAGGED\","
        + "\"refId\":31,\"imm\":0,\"stableTaggedBits\":17,\"patchable\":true}");
    DartObjectGraph.link(p, patchableSlotRec, instRec, RefType.DATA);
    DartObjectGraph.link(p, toAddr(0x1464), patchableSlotRec, RefType.READ);
    require(new DartValueAnalyzer().added(p, new AddressSet(callerPatchable.getEntryPoint()), monitor, log),
        log.toString());
    for (var ref : p.getReferenceManager().getReferencesFrom(toAddr(0x1475))) {
      require(ref.getReferenceType() != RefType.CALL_OVERRIDE_UNCONDITIONAL,
          "Explicit patchable=true PP slot must NOT propagate class into DartObjectIndex GDT devirtualization");
    }
  }

  private void testSemanticFactsBackfillsTypeClassRef(Program p, StringPropertyMap facts,
      Address anchor, DartVersionProfile profile) throws Exception {
    // Simulate an older same-generation DB where ref #1 is Double, ref #2 is Class (cid=500),
    // ref #3 is Type targeting classId=500, and ref #1 is also a base identity (base.null).
    long dblBits = Double.doubleToRawLongBits(2.5);
    var header = syntheticHeader(profile, 0, 3);
    var c0 = new DartClusterParser.ClusterMeta(0, profile.cids.doubleCid, false, false, 1, 0);
    c0.count = 1;
    c0.stopRef = 2;
    var c1 = new DartClusterParser.ClusterMeta(1, profile.cids.clazz, false, false, 2, 0);
    c1.count = 1;
    c1.stopRef = 3;
    var c2 = new DartClusterParser.ClusterMeta(2, profile.cids.type, false, false, 3, 0);
    c2.count = 1;
    c2.stopRef = 4;
    var obj1 = new DartClusterParser.ObjectData(1, profile.cids.doubleCid, new int[0], new long[] {dblBits}, -1, 0);
    var obj2 = new DartClusterParser.ObjectData(2, profile.cids.clazz, new int[0], new long[0], -1, 0);
    var obj3 = new DartClusterParser.ObjectData(3, profile.cids.type, new int[0], new long[] {500L << 3}, -1, 0);
    var clsInfo = new DartClusterParser.ClassInfo(2, 0, 0, 0, 0, 3, 0, 500, 4, 2, 0, 0, 0L);
    // In Dart 3.11 (profile.typeHasCompressedCid): classId is encoded in scalars[0] >>> 3.
    var typeInfo = new DartClusterParser.TypeInfo(3, profile.cids.type, new int[0], new long[] {500L << 3});
    var roots = new DartClusterParser.RootData(Map.of(), new int[0], new int[0], 0, new long[0], 0,
        null, Map.of("base.empty_array", 1));
    var result = new DartClusterParser.Result(header, profile, List.of(c0, c1, c2),
        List.of(obj1, obj2, obj3), Map.of(), List.of(), List.of(), List.of(), List.of(typeInfo),
        List.of(clsInfo), List.of(), List.of(), List.of(), Map.of(), 0, 0, roots, 3, List.of(), null);
    require(result.typeClassId(typeInfo) == 500, "Unexpected synthetic typeClassId: " + result.typeClassId(typeInfo));

    Address dblRec = anchor.add(1 * 8L);
    Address typeRec = anchor.add(3 * 8L);
    Address clsRec = anchor.add(2 * 8L);
    facts.add(typeRec, "{\"type\":{\"refId\":3,\"cid\":" + profile.cids.type + "}}");
    require(!facts.getString(typeRec).contains("\"typeClassRef\""), "Precondition: typeClassRef must be absent");

    DartSnapshotAnalyzer.publishSemanticFacts(p, "isolate", result, anchor, monitor);

    String updated = facts.getString(typeRec);
    require(updated != null && updated.contains("\"typeClassRef\":2"),
        "publishSemanticFacts must backfill typeClassRef on existing DBs, got: " + updated);
    String updatedDbl = facts.getString(dblRec);
    require(updatedDbl != null && updatedDbl.contains("\"doubleBits\":" + dblBits)
        && updatedDbl.contains("\"baseRole\":\"empty_array\""),
        "publishSemanticFacts must backfill doubleBits and baseRole, got: " + updatedDbl);
    boolean linked = DartObjectGraph.from(p, typeRec).stream()
        .anyMatch(e -> e.getReferenceType() == RefType.DATA && e.getToAddress().equals(clsRec));
    require(linked, "publishSemanticFacts must link Type -> Class DATA edge on backfill");
  }

  private Function discover(long start, String hex) throws Exception {
    Address entry = toAddr(start);
    var bytes = HexFormat.of().parseHex(hex);
    currentProgram.getMemory().setBytes(entry, bytes);
    var range = new AddressSet(entry, entry.add(bytes.length - 1));
    var log = new MessageLog();
    DartFunctionAnalyzer.recover(currentProgram, new AddressSet(), range, true, monitor, log);
    var function = currentProgram.getFunctionManager().getFunctionAt(entry);
    require(function != null && range.equals(function.getBody()), log.toString());
    return function;
  }

  private static String cidJson(ghidart.snapshot.DartClassId.Table cids) {
    return "{\"double\":" + cids.doubleCid
        + ",\"immutableArray\":" + cids.immutableArray
        + ",\"array\":" + cids.array
        + ",\"typedDataInt8ArrayCid\":" + cids.typedDataInt8ArrayCid
        + ",\"byteDataViewCid\":" + cids.byteDataViewCid
        + ",\"typedDataCidStride\":" + cids.typedDataCidStride
        + ",\"typedData\":" + cids.typedData
        + ",\"typedDataView\":" + cids.typedDataView
        + ",\"externalTypedData\":" + cids.externalTypedData
        + "}";
  }

  private static DartSnapshotHeader syntheticHeader(DartVersionProfile profile,
      int numBaseObjects, int numObjects) throws Exception {
    var body = new ByteArrayOutputStream();
    var hdr = ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN);
    hdr.putLong(0); // placeholder length
    hdr.putLong(profile.aotKind());
    body.write(hdr.array());
    body.write("0123456789abcdef0123456789abcdef".getBytes(StandardCharsets.US_ASCII));
    body.write("compressed-pointers\0".getBytes(StandardCharsets.US_ASCII));
    // Clustered counts (Dart 3.11: numBaseObjects, numObjects, numClusters, initialFieldTableLen,
    // instructionsTableLen, instructionTableDataOffset). VLE: byte with bit 7 set terminates.
    writeVle(body, numBaseObjects);
    writeVle(body, numObjects);
    writeVle(body, 1); // numClusters
    writeVle(body, 0); // initialFieldTableLen
    writeVle(body, 0); // instructionsTableLen
    writeVle(body, 0); // instructionTableDataOffset
    byte[] payload = body.toByteArray();
    // Prepend magic (4 bytes); length excludes magic
    var full = ByteBuffer.allocate(4 + payload.length).order(ByteOrder.LITTLE_ENDIAN);
    full.putInt(DartSnapshotHeader.SNAPSHOT_MAGIC);
    full.put(payload);
    full.putLong(4, payload.length);
    return DartSnapshotHeader.parse(full.array(), 0, profile, false);
  }

  private static void writeVle(ByteArrayOutputStream out, int value) {
    // Dart Unsigned VLE (readUnsigned): 7 bits per byte, high bit 0x80 marks the final byte.
    while (value > 0x7f) {
      out.write(value & 0x7f);
      value >>>= 7;
    }
    out.write(value | 0x80);
  }
}
