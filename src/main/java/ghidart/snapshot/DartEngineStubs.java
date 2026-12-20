package ghidart.snapshot;

import ghidart.target.DartTarget;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.function.LongUnaryOperator;
import java.util.regex.Pattern;

/** Read a matching ELF, PE or Mach-O Flutter engine's StubCode names in serialization order. */
final class DartEngineStubs {
  private static final Pattern NAME = Pattern.compile("[A-Z][A-Za-z0-9_]*");
  private static final long MAX_ENGINE_BYTES = 128L << 20;

  private record TargetIds(int elfMachine, int elfRelative, int peMachine, int machoCpuType) {
    static TargetIds forTarget(DartTarget target) {
      return switch (target) {
        case ARM64 -> new TargetIds(183, 1027, 0xaa64, 0x0100000c);
        case X64 -> new TargetIds(62, 8, 0x8664, 0x01000007);
      };
    }
  }

  private record Segment(long vaddr, long vsize, long fileOffset, long fileSize) {
    long map(long address) {
      long limit = Math.min(vsize, fileSize);
      long delta = address - vaddr;
      return delta >= 0 && delta < limit ? fileOffset + delta : -1;
    }
  }

  static List<String> read(String executable, String hash, DartTarget target) {
    if (executable == null || executable.isBlank()) return List.of();
    try {
      Path base = Path.of(executable);
      for (Path candidate : engineCandidates(base)) {
        if (!Files.isRegularFile(candidate) || Files.size(candidate) > MAX_ENGINE_BYTES) continue;
        var names = decode(Files.readAllBytes(candidate), hash, target);
        if (!names.isEmpty()) return names;
      }
      return List.of();
    } catch (IOException | java.nio.file.InvalidPathException ignored) {
      return List.of();
    }
  }

  private static List<Path> engineCandidates(Path executable) {
    var list = new ArrayList<Path>(5);
    list.add(executable.resolveSibling("libflutter.so"));
    list.add(executable.resolveSibling("flutter_windows.dll"));
    list.add(executable.resolveSibling("FlutterMacOS"));
    Path parent = executable.getParent();
    // Standard macOS bundle: Frameworks/App.framework/[Versions/A/]App -> FlutterMacOS.framework/...
    for (int up = 0; up < 3 && parent != null; up++, parent = parent.getParent()) {
      Path fw = parent.resolve("FlutterMacOS.framework");
      list.add(fw.resolve("Versions").resolve("A").resolve("FlutterMacOS"));
      list.add(fw.resolve("FlutterMacOS"));
    }
    return list;
  }

  static List<String> decode(byte[] image, String hash, DartTarget target) {
    if (image == null || image.length < 64 || hash == null || hash.equals("0".repeat(32))) {
      return List.of();
    }
    var ids = TargetIds.forTarget(target);
    byte[] slice = unwrapFatMachO(image, ids.machoCpuType());
    if (slice == null) return List.of();
    var data = ByteBuffer.wrap(slice).order(ByteOrder.LITTLE_ENDIAN);
    int magic = data.getInt(0);
    if (magic == 0x464c457f) return decodeElf(slice, data, hash, ids);
    if ((magic & 0xffff) == 0x5a4d) return decodePe(slice, data, hash, ids);
    if (magic == 0xfeedfacf) return decodeMachO(slice, data, hash, ids);
    return List.of();
  }

  private static byte[] unwrapFatMachO(byte[] image, int expectedCpu) {
    if (image.length < 8) return null;
    int beMagic = ByteBuffer.wrap(image, 0, 8).order(ByteOrder.BIG_ENDIAN).getInt(0);
    if (beMagic != 0xcafebabe && beMagic != 0xcafebabf) return image;
    var header = ByteBuffer.wrap(image).order(ByteOrder.BIG_ENDIAN);
    int count = header.getInt(4);
    if (count <= 0 || count > 16) return null;
    boolean fat64 = beMagic == 0xcafebabf;
    int entrySize = fat64 ? 32 : 20;
    if (8L + (long) count * entrySize > image.length) return null;
    for (int i = 0; i < count; i++) {
      int pos = 8 + i * entrySize;
      int cpu = header.getInt(pos);
      if (cpu != expectedCpu) continue;
      long offset = fat64 ? header.getLong(pos + 8) : Integer.toUnsignedLong(header.getInt(pos + 8));
      long size = fat64 ? header.getLong(pos + 16) : Integer.toUnsignedLong(header.getInt(pos + 12));
      if (offset < 0 || size < 64 || offset + size > image.length) return null;
      return Arrays.copyOfRange(image, (int) offset, (int) (offset + size));
    }
    return null;
  }

  private static List<String> decodeElf(byte[] image, ByteBuffer data, String hash, TargetIds ids) {
    if (data.get(4) != 2 || data.get(5) != 1 || Short.toUnsignedInt(data.getShort(18)) != ids.elfMachine()) {
      return List.of();
    }
    String bytes = new String(image, StandardCharsets.ISO_8859_1);
    if (!bytes.contains(hash + "\0")) return List.of();
    List<String> result = List.of();
    for (int p = 0; p <= image.length - 24; p += 4) {
      int size = data.getInt(p);
      List<String> candidate;
      if (size >= 4 && size <= 4096 && size % 4 == 0 && size < image.length - p
          && first(bytes, p + size)) {
        candidate = offsets(data, bytes, p, size);
      } else if (data.getLong(p + 8) == ids.elfRelative() && first(bytes, data.getLong(p + 16))) {
        candidate = elfRelocations(data, bytes, p, ids.elfRelative());
      } else {
        continue;
      }
      if (!validStubTable(candidate)) continue;
      if (!result.isEmpty() && !result.equals(candidate)) return List.of();
      result = candidate;
    }
    return result;
  }

  private static List<String> decodePe(byte[] image, ByteBuffer data, String hash, TargetIds ids) {
    int peOffset = data.getInt(0x3c);
    if (peOffset < 0 || peOffset + 24 > image.length || data.getInt(peOffset) != 0x00004550) {
      return List.of();
    }
    int machine = Short.toUnsignedInt(data.getShort(peOffset + 4));
    int sectionCount = Short.toUnsignedInt(data.getShort(peOffset + 6));
    int optSize = Short.toUnsignedInt(data.getShort(peOffset + 20));
    int optStart = peOffset + 24;
    if (machine != ids.peMachine() || optSize < 32 || optStart + optSize > image.length
        || Short.toUnsignedInt(data.getShort(optStart)) != 0x20b) {
      return List.of();
    }
    long imageBase = data.getLong(optStart + 24);
    int secTable = optStart + optSize;
    if (secTable + sectionCount * 40L > image.length) return List.of();
    var segments = new ArrayList<Segment>(sectionCount);
    for (int i = 0; i < sectionCount; i++) {
      int pos = secTable + i * 40;
      long vsize = Integer.toUnsignedLong(data.getInt(pos + 8));
      long vaddr = Integer.toUnsignedLong(data.getInt(pos + 12));
      long rawSize = Integer.toUnsignedLong(data.getInt(pos + 16));
      long rawPtr = Integer.toUnsignedLong(data.getInt(pos + 20));
      if (rawSize > 0 && rawPtr + rawSize <= image.length) {
        segments.add(new Segment(imageBase + vaddr, vsize == 0 ? rawSize : vsize, rawPtr, rawSize));
      }
    }
    if (segments.isEmpty()) return List.of();
    String bytes = new String(image, StandardCharsets.ISO_8859_1);
    if (!bytes.contains(hash + "\0")) return List.of();
    return decodeMappedTables(image, data, bytes, segments, addr -> mapAddress(segments, addr));
  }

  private static List<String> decodeMachO(byte[] image, ByteBuffer data, String hash, TargetIds ids) {
    if (data.getInt(4) != ids.machoCpuType()) return List.of();
    int ncmds = data.getInt(16);
    int sizeofcmds = data.getInt(20);
    if (ncmds <= 0 || sizeofcmds <= 0 || 32L + sizeofcmds > image.length) return List.of();
    var segments = new ArrayList<Segment>();
    boolean chainedFixups = false;
    int pos = 32;
    for (int i = 0; i < ncmds && pos + 8 <= 32 + sizeofcmds; i++) {
      int cmd = data.getInt(pos);
      int cmdSize = data.getInt(pos + 4);
      if (cmdSize < 8 || pos + cmdSize > 32 + sizeofcmds) return List.of();
      if (cmd == 0x19 && cmdSize >= 56) { // LC_SEGMENT_64
        long vmaddr = data.getLong(pos + 24);
        long vmsize = data.getLong(pos + 32);
        long fileoff = data.getLong(pos + 40);
        long filesize = data.getLong(pos + 48);
        if (filesize > 0 && fileoff >= 0 && fileoff + filesize <= image.length) {
          segments.add(new Segment(vmaddr, vmsize, fileoff, filesize));
        }
      } else if (cmd == 0x80000034) { // LC_DYLD_CHAINED_FIXUPS
        chainedFixups = true;
      }
      pos += cmdSize;
    }
    if (segments.isEmpty()) return List.of();
    String bytes = new String(image, StandardCharsets.ISO_8859_1);
    if (!bytes.contains(hash + "\0")) return List.of();
    long textBase = segments.getFirst().vaddr();
    boolean maskChained = chainedFixups;
    LongUnaryOperator mapper = raw -> {
      long direct = mapAddress(segments, raw);
      if (direct >= 0 || !maskChained) return direct;
      // Non-bind DYLD_CHAINED_PTR_64 / _OFFSET encodes the 36-bit target offset in low bits.
      if ((raw & (1L << 63)) != 0) return -1;
      long target = raw & 0xfffffffffL;
      long mapped = mapAddress(segments, textBase + target);
      return mapped >= 0 ? mapped : mapAddress(segments, target);
    };
    return decodeMappedTables(image, data, bytes, segments, mapper);
  }

  private static List<String> decodeMappedTables(byte[] image, ByteBuffer data, String bytes,
      List<Segment> segments, LongUnaryOperator mapper) {
    List<String> result = List.of();
    // 1. Container-agnostic uint32 offset table (Dart 3.10+ StubNames).
    for (int p = 0; p <= image.length - 8; p += 4) {
      int size = data.getInt(p);
      if (size < 4 || size > 4096 || size % 4 != 0 || size >= image.length - p
          || !first(bytes, p + size)) {
        continue;
      }
      var candidate = offsets(data, bytes, p, size);
      if (!validStubTable(candidate)) continue;
      if (!result.isEmpty() && !result.equals(candidate)) return List.of();
      result = candidate;
    }
    if (!result.isEmpty()) return result;
    // 2. Pointer tables in mapped sections/segments:
    //    - stride 16: StubCodeEntry { Code* (0), const char* name }
    //    - stride 8:  const char* const entry_names_[]
    for (var seg : segments) {
      int start = (int) ((seg.fileOffset() + 7) & ~7L);
      int end = (int) Math.min(image.length, seg.fileOffset() + seg.fileSize());
      for (int p = start; p <= end - 8; p += 8) {
        long strOff = mapper.applyAsLong(data.getLong(p));
        if (!first(bytes, strOff)) continue;
        // Prefer stride 16 when preceded by a null Code* slot; skip if entry[-1] was already first.
        List<String> candidate = List.of();
        if (p - 8 >= start && data.getLong(p - 8) == 0) {
          boolean precededByFirst = p - 16 >= start && p - 24 >= start
              && data.getLong(p - 24) == 0 && first(bytes, mapper.applyAsLong(data.getLong(p - 16)));
          if (!precededByFirst) {
            candidate = pointerTable(data, bytes, p, end, 16, true, mapper);
          }
        }
        if (candidate.isEmpty()) {
          boolean precededByFirst = p - 8 >= start && first(bytes, mapper.applyAsLong(data.getLong(p - 8)));
          if (!precededByFirst) {
            candidate = pointerTable(data, bytes, p, end, 8, false, mapper);
          }
        }
        if (!validStubTable(candidate)) continue;
        if (!result.isEmpty() && !result.equals(candidate)) return List.of();
        result = candidate;
      }
    }
    return result;
  }

  private static List<String> pointerTable(ByteBuffer data, String bytes, int start, int limit,
      int stride, boolean requireNullPrefix, LongUnaryOperator mapper) {
    var names = new ArrayList<String>();
    for (int p = start; p <= limit - 8; p += stride) {
      if (requireNullPrefix && data.getLong(p - 8) != 0) break;
      String name = nameAt(bytes, mapper.applyAsLong(data.getLong(p)));
      if (name == null) break;
      names.add(name);
      if (name.equals("UnknownDartCode")) return names;
    }
    return List.of();
  }

  private static long mapAddress(List<Segment> segments, long address) {
    for (var seg : segments) {
      long off = seg.map(address);
      if (off >= 0) return off;
    }
    return -1;
  }

  private static boolean validStubTable(List<String> candidate) {
    return !candidate.isEmpty()
        && candidate.contains("JumpToFrame")
        && candidate.contains("WriteBarrier")
        && candidate.contains("AllocateArray")
        && candidate.contains("StackOverflowSharedWithFPURegs")
        && new HashSet<>(candidate).size() == candidate.size();
  }

  private static boolean first(String bytes, long offset) {
    return offset >= 0 && offset < bytes.length()
        && (bytes.startsWith("JumpToFrame\0", (int) offset)
            || bytes.startsWith("GetCStackPointer\0", (int) offset));
  }

  // StubNames: table-relative uint32 offsets followed by packed C strings.
  private static List<String> offsets(ByteBuffer data, String bytes, int base, int size) {
    var names = new ArrayList<String>();
    int next = base + size;
    for (int p = base; p < base + size; p += 4) {
      if (data.getInt(p) != next - base) return List.of();
      String name = nameAt(bytes, next);
      if (name == null) return List.of();
      names.add(name);
      next += name.length() + 1;
    }
    return !names.isEmpty() && names.getLast().equals("UnknownDartCode") ? names : List.of();
  }

  // Older StubCodeEntry { Code*, const char* } (stride 16) or const char*[] (stride 8).
  // Each name has one ELF64 Rela record. Only accept the observed zero-based read-only mapping.
  private static List<String> elfRelocations(ByteBuffer data, String bytes, int start, int relative) {
    long target = data.getLong(start);
    for (int stride : new int[] {16, 8}) {
      if (start >= 24 && data.getLong(start - 16) == relative
          && data.getLong(start - 24) == target - stride
          && first(bytes, data.getLong(start - 8))) continue;
      var names = new ArrayList<String>();
      long expected = target;
      for (int p = start; p <= data.limit() - 24; p += 24, expected += stride) {
        if (data.getLong(p) != expected || data.getLong(p + 8) != relative) break;
        String name = nameAt(bytes, data.getLong(p + 16));
        if (name == null) break;
        names.add(name);
        if (name.equals("UnknownDartCode")) return names;
      }
    }
    return List.of();
  }

  private static String nameAt(String bytes, long offset) {
    if (offset < 0 || offset >= bytes.length()) return null;
    int end = bytes.indexOf('\0', (int) offset, (int) Math.min(bytes.length(), offset + 128));
    if (end < 0) return null;
    String name = bytes.substring((int) offset, end);
    return NAME.matcher(name).matches() ? name : null;
  }
}
