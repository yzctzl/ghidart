package ghidart.snapshot;

import com.google.gson.JsonParser;
import ghidart.snapshot.DartClusterParser.CodeEntry;
import ghidart.target.DartTarget;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.address.GenericAddressSpace;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.List;

/** No database or SDK needed. Exercise both sides of independent format changes. */
public class SnapshotLayoutTest {
  public static void main(String[] args) throws Exception {
    try (var stream = SnapshotLayoutTest.class.getResourceAsStream("/ghidart/snapshot-roots.json");
         var reader = new InputStreamReader(stream, StandardCharsets.UTF_8)) {
      var layouts = JsonParser.parseReader(reader).getAsJsonObject().getAsJsonObject("layouts");
      for (String version : layouts.keySet()) {
        var profile = DartVersionProfile.forVersion(version);
        var ids = profile.cids;
        require(ids.nameOf(ids.code).equals("Code"), version);
        require(DartClusterParser.classifyAlloc(0, ids) == DartClusterParser.AllocKind.UNKNOWN, version);
        require(DartClusterParser.classifyAlloc(ids.numPredefinedCids, ids)
            == DartClusterParser.AllocKind.INSTANCE, version);
        for (int cid : new int[] {ids.float32x4, ids.int32x4, ids.float64x2}) {
          require(DartClusterParser.getFillSpec(cid, null, profile).kind
              == DartClusterParser.FillKind.SIMD128, version);
        }
        require(profile.entries(DartTarget.ARM64).equals(
            profile.withCompressedPointers(!profile.compressedPointers).entries(DartTarget.ARM64)), version);
      }
    }
    var old = DartVersionProfile.forVersion("3.13.3").cids;
    var current = DartVersionProfile.forVersion("3.14.2").cids;
    require(old.localVarDescriptor == 0 && old.exceptionHandlers == 28, "pre-3.14");
    require(current.localVarDescriptor == 28 && current.exceptionHandlers == 29, "3.14");
    entries("2.18.0", 16, 20);
    entries("2.19.0", 20, 24);
  }

  private static void entries(String version, int bits, int normal) throws Exception {
    var profile = DartVersionProfile.forVersion(version);
    var layout = profile.entries(DartTarget.ARM64);
    require(profile.dataLayout.classId(-1L) == (1 << bits) - 1, version);
    require(layout.monomorphic() == 8 && layout.normalOffset(6) == 0
        && layout.normalOffset(7) == normal, version);
    var local = new CodeEntry(1, 0, 0, 7, 32, 0);
    var deferred = new CodeEntry(2, 0, -1, 7, 0, 0);
    var table = DartInstructionsTable.fromCodeEntries(List.of(local, deferred));
    var image = new GenericAddressSpace("ram", 64, AddressSpace.TYPE_RAM, 0).getAddress(0x1000);
    var snapshot = new DartSnapshotAnalyzer.Snapshot("test", image, image, new byte[0], null,
        table.withInstructionLimit(80, layout.target()), List.of(), false, "", layout);
    require(snapshot.codeTarget(local).orElseThrow().equals(image.add(32 + normal)), version);
    require(snapshot.codeTarget(deferred).isEmpty(), "deferred Code acquired a local PC");
    try {
      table.withInstructionLimit(81, layout.target());
      throw new AssertionError("unaligned ARM64 end accepted");
    } catch (IOException expected) {
      require(expected.getMessage().contains("unaligned"), expected.getMessage());
    }
  }

  private static void require(boolean ok, String subject) {
    if (!ok) throw new AssertionError(subject);
  }
}
