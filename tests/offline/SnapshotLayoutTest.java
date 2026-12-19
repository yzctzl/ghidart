package ghidart.snapshot;

import com.google.gson.JsonParser;
import ghidart.snapshot.DartClusterParser.CodeEntry;
import ghidart.target.DartTarget;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.address.GenericAddressSpace;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.List;

/** No database or SDK needed. Exercise both sides of independent format changes. */
public class SnapshotLayoutTest {
  public static void main(String[] args) throws Exception {
    enginePairing();
    try (var stream = SnapshotLayoutTest.class.getResourceAsStream("/ghidart/snapshot-roots.json");
         var reader = new InputStreamReader(stream, StandardCharsets.UTF_8)) {
      var layouts = JsonParser.parseReader(reader).getAsJsonObject().getAsJsonObject("layouts");
      for (String version : layouts.keySet()) {
        var profile = DartVersionProfile.forVersion(version);
        var x64 = profile.entries(DartTarget.X64);
        require(x64.monomorphic() == 8 && x64.normalOffset(6) == 0
            && x64.normalOffset(7) == 22 && x64.target().aligned(23), "x64 " + version);
        var ids = profile.cids;
        require(ids.nameOf(ids.code).equals("Code"), version);
        require(DartClusterParser.classifyAlloc(0, ids) == DartClusterParser.AllocKind.UNKNOWN, version);
        require(DartClusterParser.classifyAlloc(ids.numPredefinedCids, ids)
            == DartClusterParser.AllocKind.INSTANCE, version);
        for (int cid : new int[] {ids.float32x4, ids.int32x4, ids.float64x2}) {
          require(DartClusterParser.getFillSpec(cid, profile).kind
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
    // Alloc | local payload | references and optional state. Marker 0xc0
    // encodes signed zero, 0x80 unsigned zero. In 3.14 the two helper refs
    // precede the payload and bit 4 replaces bit 3 as the discard flag.
    code("2.12.0", "8180 8481 82838485868788c0", 2, 3, 0);
    code("2.13.0", "8180 8481 84c085868788898a", 5, 6, 0);
    code("2.13.0", "8180 8481 84c8", 0, 0, 8);
    code("2.14.0", "81c880 8481 84", 0, 0, 8);
    code("2.16.0", "81c881c8 83 84", 0, 0, 8);
    code("3.14.2", "81d081d0 8182 83 84", 0, 0, 16);
    code("3.14.2", "81c880 8181 83 848586878889", 4, 5, 8);
    entries("2.18.0", 16, 20);
    entries("2.19.0", 20, 24);
  }

  private static void code(String version, String bytes, int owner, int exception, int bits)
      throws Exception {
    var profile = DartVersionProfile.forVersion(version);
    var stream = new DartStream(java.util.HexFormat.of().parseHex(bytes.replace(" ", "")));
    var cluster = new DartClusterParser.ClusterMeta(0, profile.cids.code, false, false, 1, 0);
    cluster.count = DartClusterParser.readCodeAlloc(stream, cluster, profile.codeLayout);
    cluster.stopRef = 1 + (int) cluster.count;
    var codes = new java.util.ArrayList<CodeEntry>();
    var objects = new java.util.ArrayList<DartClusterParser.ObjectData>();
    DartClusterParser.readFillCode(stream, cluster, profile, 7, new long[1], codes, objects);
    var first = codes.getFirst();
    require(!stream.hasRemaining() && first.clusterIndex == 7 && first.ownerRef == owner
        && first.exceptionRef == exception && objects.getFirst().scalars()[0] == bits, version);
    if (cluster.count == 2) {
      require(codes.getLast().clusterIndex == -1 && objects.getLast().references().length == 0
          && objects.getLast().scalars()[0] == bits, "deferred " + version);
    }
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

  private static void enginePairing() {
    var bytes = ByteBuffer.allocate(512).order(ByteOrder.LITTLE_ENDIAN);
    bytes.putInt(0x464c457f).put((byte) 2).put((byte) 1);
    String hash = "a".repeat(32);
    bytes.position(64).put(hash.getBytes(StandardCharsets.US_ASCII));
    var names = List.of("JumpToFrame", "WriteBarrier", "AllocateArray",
        "StackOverflowSharedWithFPURegs", "UnknownDartCode");
    bytes.position(320);
    for (int i = 0; i < names.size(); i++) {
      int rela = 128 + 24 * i;
      bytes.putLong(rela, 0x1000 + i * 16).putLong(rela + 8, 8).putLong(rela + 16, bytes.position());
      bytes.put(names.get(i).getBytes(StandardCharsets.US_ASCII)).put((byte) 0);
    }
    bytes.putShort(18, (short) 62);
    require(DartEngineStubs.decode(bytes.array(), hash, DartTarget.X64).equals(names), "x64 Rela");
    require(DartEngineStubs.decode(bytes.array(), hash, DartTarget.ARM64).isEmpty(), "wrong CPU");
    bytes.putShort(18, (short) 183);
    require(DartEngineStubs.decode(bytes.array(), hash, DartTarget.ARM64).isEmpty(), "wrong Rela");
    for (int i = 0; i < names.size(); i++) bytes.putLong(136 + 24 * i, 1027);
    require(DartEngineStubs.decode(bytes.array(), hash, DartTarget.ARM64).equals(names), "ARM64 Rela");
  }

  private static void require(boolean ok, String subject) {
    if (!ok) throw new AssertionError(subject);
  }
}
