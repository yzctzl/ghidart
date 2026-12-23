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
    require(DartVersionProfile.forVersion("2.13.0").funcTypeResultRef == 2
        && DartVersionProfile.forVersion("3.0.5").funcTypeResultRef == 2
        && DartVersionProfile.forVersion("3.1.0").funcTypeResultRef == 3
        && DartVersionProfile.forVersion("3.14.2").funcTypeResultRef == 3, "funcTypeResultRef");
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
    pcDescriptors();
  }

  private static void pcDescriptors() {
    // Records: (kind=7, tryIndex=-1 -> km=7, dp=0x10),
    //          (kind=7, tryIndex=0  -> km=0x0f, dp=0x24 -> pc=0x34),
    //          (kind=7, tryIndex=2  -> km=0x1f, dp=0x84 (2-byte SLEB: 0x84,0x01) -> pc=0xb8).
    byte[] raw = new byte[] {
        0x07, 0x10,
        0x0f, 0x24,
        0x1f, (byte) 0x84, 0x01
    };
    var sites = DartExceptionHandlers.decodePcDescriptors(raw, 0, raw.length);
    require(sites.size() == 2, "expected 2 try sites, got " + sites);
    require(sites.get(0).returnPcOffset() == 0x34 && sites.get(0).tryIndex() == 0,
        "first try site mismatch: " + sites.get(0));
    require(sites.get(1).returnPcOffset() == 0xb8 && sites.get(1).tryIndex() == 2,
        "second try site mismatch: " + sites.get(1));
    // Malformed / truncated SLEB128 must terminate cleanly without throwing.
    byte[] truncated = new byte[] {0x0f, (byte) 0x80};
    require(DartExceptionHandlers.decodePcDescriptors(truncated, 0, truncated.length).isEmpty(),
        "truncated SLEB128 must yield empty list");
    require(DartExceptionHandlers.decodePcDescriptors(raw, 2, 0).isEmpty(), "zero length");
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
    var names = List.of("JumpToFrame", "WriteBarrier", "AllocateArray",
        "StackOverflowSharedWithFPURegs", "UnknownDartCode");
    var withStackPtr = List.of("GetCStackPointer", "JumpToFrame", "WriteBarrier",
        "AllocateArray", "StackOverflowSharedWithFPURegs", "UnknownDartCode");
    String hash = "a".repeat(32);

    // 1. ELF64 Rela (stride 16 and stride 8)
    for (int stride : new int[] {16, 8}) {
      var bytes = ByteBuffer.allocate(512).order(ByteOrder.LITTLE_ENDIAN);
      bytes.putInt(0x464c457f).put((byte) 2).put((byte) 1);
      bytes.position(64).put(hash.getBytes(StandardCharsets.US_ASCII));
      bytes.position(320);
      for (int i = 0; i < names.size(); i++) {
        int rela = 128 + 24 * i;
        bytes.putLong(rela, 0x1000 + (long) i * stride).putLong(rela + 8, 8).putLong(rela + 16, bytes.position());
        bytes.put(names.get(i).getBytes(StandardCharsets.US_ASCII)).put((byte) 0);
      }
      bytes.putShort(18, (short) 62);
      require(DartEngineStubs.decode(bytes.array(), hash, DartTarget.X64).equals(names), "x64 Rela stride " + stride);
      require(DartEngineStubs.decode(bytes.array(), hash, DartTarget.ARM64).isEmpty(), "wrong CPU");
      bytes.putShort(18, (short) 183);
      require(DartEngineStubs.decode(bytes.array(), hash, DartTarget.ARM64).isEmpty(), "wrong Rela");
      for (int i = 0; i < names.size(); i++) bytes.putLong(136 + 24 * i, 1027);
      require(DartEngineStubs.decode(bytes.array(), hash, DartTarget.ARM64).equals(names), "ARM64 Rela stride " + stride);
    }

    // 2. PE64 (stride 16 StubCodeEntry with GetCStackPointer prefix, and stride 8 entry_names_)
    byte[] pe16 = buildSyntheticPe(0x8664, hash, withStackPtr, 16);
    require(DartEngineStubs.decode(pe16, hash, DartTarget.X64).equals(withStackPtr), "PE x64 stride 16");
    require(DartEngineStubs.decode(pe16, hash, DartTarget.ARM64).isEmpty(), "PE wrong CPU");
    require(DartEngineStubs.decode(pe16, "b".repeat(32), DartTarget.X64).isEmpty(), "PE wrong hash");
    byte[] pe8 = buildSyntheticPe(0xaa64, hash, names, 8);
    require(DartEngineStubs.decode(pe8, hash, DartTarget.ARM64).equals(names), "PE ARM64 stride 8");

    // 3. Mach-O 64 (stride 16, stride 8, and Universal/Fat Mach-O)
    byte[] machoX64 = buildSyntheticMachO(0x01000007, hash, withStackPtr, 16);
    byte[] machoArm64 = buildSyntheticMachO(0x0100000c, hash, names, 8);
    require(DartEngineStubs.decode(machoX64, hash, DartTarget.X64).equals(withStackPtr), "Mach-O x64 stride 16");
    require(DartEngineStubs.decode(machoX64, hash, DartTarget.ARM64).isEmpty(), "Mach-O wrong CPU");
    require(DartEngineStubs.decode(machoArm64, hash, DartTarget.ARM64).equals(names), "Mach-O ARM64 stride 8");
    byte[] fat = buildSyntheticFatMachO(0x01000007, machoX64, 0x0100000c, machoArm64);
    require(DartEngineStubs.decode(fat, hash, DartTarget.X64).equals(withStackPtr), "Fat Mach-O x64");
    require(DartEngineStubs.decode(fat, hash, DartTarget.ARM64).equals(names), "Fat Mach-O ARM64");
  }

  private static byte[] buildSyntheticPe(int machine, String hash, List<String> names, int stride) {
    var b = ByteBuffer.allocate(2048).order(ByteOrder.LITTLE_ENDIAN);
    b.putShort(0, (short) 0x5a4d); // MZ
    int pe = 0x80;
    b.putInt(0x3c, pe);
    b.putInt(pe, 0x00004550); // PE\0\0
    b.putShort(pe + 4, (short) machine);
    b.putShort(pe + 6, (short) 1); // 1 section
    int optSize = 0xf0;
    b.putShort(pe + 20, (short) optSize);
    int opt = pe + 24;
    b.putShort(opt, (short) 0x20b); // PE32+
    long imageBase = 0x180000000L;
    b.putLong(opt + 24, imageBase);
    int sec = opt + optSize;
    int rawPtr = 0x200;
    int vaddr = 0x1000;
    int rawSize = 0x600;
    b.putInt(sec + 8, rawSize);
    b.putInt(sec + 12, vaddr);
    b.putInt(sec + 16, rawSize);
    b.putInt(sec + 20, rawPtr);
    b.position(rawPtr);
    b.put(hash.getBytes(StandardCharsets.US_ASCII)).put((byte) 0);
    int strStart = rawPtr + 0x200;
    int tblStart = rawPtr + 0x80;
    int curStr = strStart;
    for (int i = 0; i < names.size(); i++) {
      long va = imageBase + vaddr + (curStr - rawPtr);
      if (stride == 16) {
        b.putLong(tblStart + i * 16, 0L);
        b.putLong(tblStart + i * 16 + 8, va);
      } else {
        b.putLong(tblStart + i * 8, va);
      }
      byte[] raw = names.get(i).getBytes(StandardCharsets.US_ASCII);
      b.position(curStr).put(raw).put((byte) 0);
      curStr += raw.length + 1;
    }
    return b.array();
  }

  private static byte[] buildSyntheticMachO(int cpuType, String hash, List<String> names, int stride) {
    var b = ByteBuffer.allocate(2048).order(ByteOrder.LITTLE_ENDIAN);
    b.putInt(0, 0xfeedfacf);
    b.putInt(4, cpuType);
    b.putInt(16, 1); // 1 load command
    b.putInt(20, 72); // LC_SEGMENT_64 size
    int lc = 32;
    b.putInt(lc, 0x19); // LC_SEGMENT_64
    b.putInt(lc + 4, 72);
    b.putLong(lc + 24, 0L); // vmaddr
    b.putLong(lc + 32, 2048L); // vmsize
    b.putLong(lc + 40, 0L); // fileoff
    b.putLong(lc + 48, 2048L); // filesize
    b.position(0x100).put(hash.getBytes(StandardCharsets.US_ASCII)).put((byte) 0);
    int tblStart = 0x200;
    int curStr = 0x400;
    for (int i = 0; i < names.size(); i++) {
      if (stride == 16) {
        b.putLong(tblStart + i * 16, 0L);
        b.putLong(tblStart + i * 16 + 8, curStr);
      } else {
        b.putLong(tblStart + i * 8, curStr);
      }
      byte[] raw = names.get(i).getBytes(StandardCharsets.US_ASCII);
      b.position(curStr).put(raw).put((byte) 0);
      curStr += raw.length + 1;
    }
    return b.array();
  }

  private static byte[] buildSyntheticFatMachO(int cpu1, byte[] s1, int cpu2, byte[] s2) {
    int off1 = 0x100;
    int off2 = off1 + s1.length;
    var b = ByteBuffer.allocate(off2 + s2.length).order(ByteOrder.BIG_ENDIAN);
    b.putInt(0, 0xcafebabe);
    b.putInt(4, 2);
    b.putInt(8, cpu1).putInt(16, off1).putInt(20, s1.length);
    b.putInt(28, cpu2).putInt(36, off2).putInt(40, s2.length);
    System.arraycopy(s1, 0, b.array(), off1, s1.length);
    System.arraycopy(s2, 0, b.array(), off2, s2.length);
    return b.array();
  }

  private static void require(boolean ok, String subject) {
    if (!ok) throw new AssertionError(subject);
  }
}
