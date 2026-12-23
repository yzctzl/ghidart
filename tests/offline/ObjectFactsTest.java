package ghidart.snapshot;

import com.google.gson.JsonParser;
import ghidart.analysis.DartStubContracts;
import ghidart.analysis.DartThreadAnalyzer;
import ghidart.target.DartTarget;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Offline unit tests for DartObjectFacts, DartThreadAnalyzer role resolution, and DartStubContracts. */
public final class ObjectFactsTest {
  private static void require(boolean ok, String reason) {
    if (!ok) throw new AssertionError(reason);
  }

  public static void main(String[] args) throws IOException {
    testArguments();
    testPoolSlotPatchability();
    testStableTaggedSlot();
    testDoubleBitsAndAccessors();
    testStringLiteralSafety();
    testStubCallingConventions();
    testThreadRoleSourceLifecycle();
    testStackOverflowSlots();
    testLayerBoundaries();
    System.out.println("ObjectFactsTest passed");
  }

  private static void testArguments() {
    var cache = JsonParser.parseString("{\"maxArguments\":[31,2],\"icData\":4}").getAsJsonObject();
    require(DartArguments.cached(31, 39, cache).equals(new DartArguments.Cached(0, 31))
        && DartArguments.cached(32, 39, cache).equals(new DartArguments.Cached(1, 0))
        && DartArguments.cached(34, 39, cache).equals(new DartArguments.Cached(1, 2)),
        "cached descriptors must follow SDK group order");
    require(DartArguments.cached(35, 39, cache) == null && DartArguments.cached(33, 38, cache) == null,
        "ICData or shifted cache accepted as an arguments descriptor");
    var registers = DartArguments.decode(List.of(0L, 3L, 0L, 3L));
    require(registers.registers() == 3 && registers.stack().isEmpty(), "zero stack words");
    require(DartArguments.decode(List.of(1L, 0L, 0L, 0L)).stack().equals(List.of("typeArguments")),
        "type vector is not counted as a positional input");
    require(DartArguments.decode(List.of(0L, 1L, 0L, 0L, "x", 0L)) == null,
        "named argument without a stack slot");
    var mixed = DartArguments.decode(List.of(0L, 5L, 2L, 3L, "a", 3L, "b", 4L));
    require(mixed.registers() == 3 && mixed.stack().equals(List.of("b", "a")),
        "named arguments must follow physical stack order");
    var generic = DartArguments.decode(List.of(2L, 2L, 2L, 2L));
    require(generic.hasTypeVector() && generic.stackReceiverSlot() == 1, "receiver immediately below the type vector");
    var named = DartArguments.decode(List.of(0L, 2L, 2L, 1L, "typeArguments", 1L));
    require(!named.hasTypeVector() && named.stackReceiverSlot() == 1, "a named argument is not a type vector");
    require(generic.stack().equals(List.of("arg1", "arg0", "typeArguments")),
        "type vector occupies one word");
    require(DartArguments.decode(List.of(0L, 2L, 2L, 0L, "a", 1L, "b", 1L)) == null,
        "conflicting positions");
    require(DartArguments.decode(List.of(0L, 2L, 1L, 1L, "a", 0L)) == null,
        "named argument overlaps positional input");
    require(DartArguments.decode(List.of(0L, 2L, 2L, 1L)) == null, "missing name");
  }

  private static void testPoolSlotPatchability() {
    // Explicit "patchable" boolean from DartClusterParser overrides legacy bit heuristics.
    var explicitPatchable = JsonParser.parseString("{\"patchable\":true,\"bits\":17}").getAsJsonObject();
    require(DartObjectFacts.isPoolSlotPatchable(explicitPatchable, "TAGGED", 0x11, 0x11),
        "explicit patchable=true must override stable bits");
    var explicitFixed = JsonParser.parseString("{\"patchable\":false,\"bits\":1}").getAsJsonObject();
    require(!DartObjectFacts.isPoolSlotPatchable(explicitFixed, "TAGGED", 0x01, 0x11),
        "explicit patchable=false must override legacy bit heuristic");

    // EMPTY and NATIVE slots are always runtime-filled/patchable.
    require(DartObjectFacts.isPoolSlotPatchable(explicitFixed, "EMPTY", 0x10, 0x11),
        "EMPTY slot must always be patchable");
    require(DartObjectFacts.isPoolSlotPatchable(explicitFixed, "NATIVE", 0x10, 0x11),
        "NATIVE slot must always be patchable");

    // Pre-v2 legacy fallback: new format (bit 4 = 0x10) vs old format (bit 7 = 0x80).
    var legacy = JsonParser.parseString("{}").getAsJsonObject();
    require(!DartObjectFacts.isPoolSlotPatchable(legacy, "TAGGED", 0x11, 0x11),
        "legacy new-format non-patchable bit 0x10");
    require(DartObjectFacts.isPoolSlotPatchable(legacy, "TAGGED", 0x01, 0x11),
        "legacy new-format patchable (bit 0x10 clear)");
    require(!DartObjectFacts.isPoolSlotPatchable(legacy, "TAGGED", 0x81, 0x81),
        "legacy old-format non-patchable bit 0x80");
    require(DartObjectFacts.isPoolSlotPatchable(legacy, "TAGGED", 0x01, 0x81),
        "legacy old-format patchable (bit 0x80 clear)");
  }

  private static void testStableTaggedSlot() {
    var patchableOverride = JsonParser.parseString(
        "{\"poolRef\":1,\"kind\":\"TAGGED\",\"bits\":17,\"stableTaggedBits\":17,\"patchable\":true}")
        .getAsJsonObject();
    require(!DartObjectFacts.isStableTaggedSlot(patchableOverride),
        "Explicit patchable=true must reject stability even when bits == stableTaggedBits");

    var stable = JsonParser.parseString(
        "{\"poolRef\":1,\"kind\":\"TAGGED\",\"bits\":17,\"stableTaggedBits\":17,\"patchable\":false}")
        .getAsJsonObject();
    require(DartObjectFacts.isStableTaggedSlot(stable),
        "Explicit patchable=false with matching bits must be stable");

    var legacyStable = JsonParser.parseString(
        "{\"poolRef\":1,\"kind\":\"TAGGED\",\"bits\":17,\"stableTaggedBits\":17}")
        .getAsJsonObject();
    require(DartObjectFacts.isStableTaggedSlot(legacyStable),
        "Legacy pre-v2 slot with bits == stableTaggedBits must be stable");

    var legacyPatchable = JsonParser.parseString(
        "{\"poolRef\":1,\"kind\":\"TAGGED\",\"bits\":1,\"stableTaggedBits\":17}")
        .getAsJsonObject();
    require(!DartObjectFacts.isStableTaggedSlot(legacyPatchable),
        "Legacy pre-v2 slot with bits != stableTaggedBits must NOT be stable");

    var immediate = JsonParser.parseString(
        "{\"poolRef\":1,\"kind\":\"IMMEDIATE\",\"bits\":16,\"stableTaggedBits\":17,\"patchable\":false}")
        .getAsJsonObject();
    require(!DartObjectFacts.isStableTaggedSlot(immediate),
        "IMMEDIATE slot is not a stable TAGGED object slot");

    var missingPoolRef = JsonParser.parseString(
        "{\"kind\":\"TAGGED\",\"bits\":17,\"stableTaggedBits\":17,\"patchable\":false}")
        .getAsJsonObject();
    require(!DartObjectFacts.isStableTaggedSlot(missingPoolRef),
        "Slot without poolRef must NOT be stable");
  }

  private static void testThreadRoleSourceLifecycle() {
    var sources = new LinkedHashMap<String, DartThreadAnalyzer.RoleEvidence>();
    sources.put("snapshot:vm", new DartThreadAnalyzer.RoleEvidence(
        Map.of("stack_limit", 0x38L, "write_barrier_mask", 0x50L), Set.of()));
    var r1 = DartThreadAnalyzer.resolveThreadRoles(sources);
    require(Long.valueOf(0x38L).equals(r1.roles().get("stack_limit"))
        && Long.valueOf(0x50L).equals(r1.roles().get("write_barrier_mask"))
        && r1.conflicted().isEmpty(), "Initial single-source resolution");

    // Cross-source conflict on write_barrier_mask revokes it while preserving stack_limit.
    sources.put("snapshot:isolate", new DartThreadAnalyzer.RoleEvidence(
        Map.of("write_barrier_mask", 0x58L, "heap_base", 0x68L), Set.of()));
    var r2 = DartThreadAnalyzer.resolveThreadRoles(sources);
    require(!r2.roles().containsKey("write_barrier_mask")
        && r2.conflicted().contains("write_barrier_mask"),
        "Cross-source disagreement must conflict write_barrier_mask");
    require(Long.valueOf(0x38L).equals(r2.roles().get("stack_limit"))
        && Long.valueOf(0x68L).equals(r2.roles().get("heap_base")),
        "Unrelated roles must stay proved during conflict");

    // Updating the conflicting source clears the conflict and recovers write_barrier_mask.
    sources.put("snapshot:isolate", new DartThreadAnalyzer.RoleEvidence(
        Map.of("write_barrier_mask", 0x50L, "heap_base", 0x68L), Set.of()));
    var r3 = DartThreadAnalyzer.resolveThreadRoles(sources);
    require(Long.valueOf(0x50L).equals(r3.roles().get("write_barrier_mask"))
        && !r3.conflicted().contains("write_barrier_mask"),
        "Resolving conflicting source must automatically recover role");

    // Cross-role offset collision revokes both roles, and removing one source recovers the other.
    sources.put("extra", new DartThreadAnalyzer.RoleEvidence(
        Map.of("dispatch_table", 0x68L), Set.of()));
    var r4 = DartThreadAnalyzer.resolveThreadRoles(sources);
    require(!r4.roles().containsKey("heap_base") && !r4.roles().containsKey("dispatch_table")
        && r4.conflicted().contains("heap_base") && r4.conflicted().contains("dispatch_table"),
        "Two roles claiming same offset must both be conflicted");
    sources.remove("extra");
    var r5 = DartThreadAnalyzer.resolveThreadRoles(sources);
    require(Long.valueOf(0x68L).equals(r5.roles().get("heap_base"))
        && !r5.conflicted().contains("heap_base"),
        "Removing colliding source must recover heap_base");

    // Removing all sources clears all roles cleanly.
    sources.clear();
    var r6 = DartThreadAnalyzer.resolveThreadRoles(sources);
    require(r6.roles().isEmpty() && r6.conflicted().isEmpty(),
        "Clearing all sources must leave zero proved roles");
  }

  private static void testStackOverflowSlots() {
    String primary = "stack_overflow_stub";
    String alt = "stack_overflow_stub_alt";
    var sources = new LinkedHashMap<String, DartThreadAnalyzer.RoleEvidence>();
    sources.put("vm", new DartThreadAnalyzer.RoleEvidence(Map.of(primary, 0x248L), Set.of()));
    sources.put("isolate", new DartThreadAnalyzer.RoleEvidence(
        Map.of(primary, 0x240L, alt, 0x248L), Set.of()));
    var pair = DartThreadAnalyzer.resolveThreadRoles(sources);
    require(pair.roles().equals(Map.of(primary, 0x240L, alt, 0x248L)),
        "Adjacent guard slots must agree regardless of local frequency");
    sources.put("vm", new DartThreadAnalyzer.RoleEvidence(Map.of(primary, 0x260L), Set.of()));
    var conflict = DartThreadAnalyzer.resolveThreadRoles(sources);
    require(conflict.roles().isEmpty() && conflict.conflicted().contains(primary),
        "Three guard slots must not leave a stale alternate");
  }

  private static void testLayerBoundaries() throws IOException {
    // Low-level DB publishing helpers in listing/ must never depend back on analysis/.
    for (String rel : List.of(
        "src/main/java/ghidart/listing/DartSlotViews.java",
        "src/main/java/ghidart/listing/DartNamespaces.java")) {
      Path path = Path.of(rel);
      if (!Files.exists(path)) continue;
      String src = Files.readString(path);
      require(!src.contains("ghidart.analysis."),
          rel + " must not depend on ghidart.analysis.*");
    }
  }

  private static void testDoubleBitsAndAccessors() {
    long pi = Double.doubleToRawLongBits(Math.PI);
    long negZero = Double.doubleToRawLongBits(-0.0);
    var structured = JsonParser.parseString(
        "{\"doubleBits\":" + pi + ",\"serialized\":{\"cid\":62,\"scalars\":[" + negZero + "]}}")
        .getAsJsonObject();
    require(Long.valueOf(pi).equals(DartObjectFacts.doubleBits(structured)),
        "doubleBits must take precedence over serialized.scalars[0]");

    var serializedOnly = JsonParser.parseString(
        "{\"serialized\":{\"cid\":62,\"scalars\":[" + negZero + "]}}").getAsJsonObject();
    require(Long.valueOf(negZero).equals(DartObjectFacts.doubleBits(serializedOnly)),
        "serialized.scalars[0] fallback must preserve -0.0 raw bits");
    require(DartObjectFacts.serializedCid(serializedOnly) == 62, "serializedCid");
    require(DartObjectFacts.matchesCid(Map.of("double", 62), "double", 62), "matchesCid positive");
    require(!DartObjectFacts.matchesCid(Map.of("double", 0), "double", 0), "cid 0 must never match");

    var withObjOwner = JsonParser.parseString("{\"object\":{\"ownerRefId\":42}}").getAsJsonObject();
    var withDeclOwner = JsonParser.parseString("{\"declaration\":{\"ownerRefId\":99}}").getAsJsonObject();
    require(DartObjectFacts.ownerRefId(withObjOwner) == 42, "object.ownerRefId");
    require(DartObjectFacts.ownerRefId(withDeclOwner) == 99, "declaration.ownerRefId");
  }

  private static void testStringLiteralSafety() {
    require(DartPoolValues.stringLiteralProblem("hello 世界") == null, "valid UTF-8 string");
    require(DartPoolValues.stringLiteralProblem("") == null, "empty string is valid");
    require(DartPoolValues.stringLiteralProblem("a\0b") != null, "embedded NUL must be rejected");
    require(DartPoolValues.stringLiteralProblem("bad\ud800surrogate") != null,
        "unpaired UTF-16 surrogate must be rejected");
    require(DartPoolValues.stringLiteralProblem(null) != null, "null string must be rejected");
  }

  private static void testStubCallingConventions() {
    require("__dart_barrier_RDI".equals(DartStubContracts.writeBarrierConvention(DartTarget.X64, "RDI")),
        "x64 barrier convention");
    require("__dart_arm64_barrier_x2".equals(DartStubContracts.writeBarrierConvention(DartTarget.ARM64, "x2")),
        "ARM64 barrier convention");
    require(List.of("value").equals(DartStubContracts.writeBarrierParams(DartTarget.X64, "RAX")),
        "x64 RAX barrier takes single value parameter");
    require(List.of("value", "object").equals(DartStubContracts.writeBarrierParams(DartTarget.X64, "RDI")),
        "x64 non-RAX barrier takes value + object");
    require(List.of("value").equals(DartStubContracts.writeBarrierParams(DartTarget.ARM64, "x0")),
        "ARM64 x0 barrier takes single value parameter");
    require(List.of("value", "object").equals(DartStubContracts.writeBarrierParams(DartTarget.ARM64, "x2")),
        "ARM64 non-x0 barrier takes value + object");
    require("__dart_guard".equals(DartStubContracts.guardConvention(DartTarget.X64)), "x64 guard");
    require("__dart_arm64_guard".equals(DartStubContracts.guardConvention(DartTarget.ARM64)), "ARM64 guard");
    require("__dart_array_barrier".equals(DartStubContracts.arrayBarrierConvention(DartTarget.X64)),
        "x64 array barrier");
    require("__dart_arm64_array_barrier".equals(DartStubContracts.arrayBarrierConvention(DartTarget.ARM64)),
        "ARM64 array barrier");
    require("__dart_barrier_RDX".equals(DartStubContracts.writeBarrierEntryConvention(DartTarget.X64)),
        "x64 write_barrier_entry");
    require(DartStubContracts.writeBarrierEntryConvention(DartTarget.ARM64) == null,
        "ARM64 write_barrier_entry has no fixed wrapper convention");
  }
}
