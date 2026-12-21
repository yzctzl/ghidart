package ghidart.snapshot;

import com.google.gson.JsonParser;
import ghidart.analysis.DartStubContracts;
import ghidart.target.DartTarget;
import java.util.List;
import java.util.Map;

/** Offline unit tests for DartObjectFacts, DartPoolValues helpers, and DartStubContracts conventions. */
public final class ObjectFactsTest {
  private static void require(boolean ok, String reason) {
    if (!ok) throw new AssertionError(reason);
  }

  public static void main(String[] args) {
    testPoolSlotPatchability();
    testDoubleBitsAndAccessors();
    testStringLiteralSafety();
    testStubCallingConventions();
    System.out.println("ObjectFactsTest passed");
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
