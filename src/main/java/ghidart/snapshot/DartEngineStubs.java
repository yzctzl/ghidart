package ghidart.snapshot;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.regex.Pattern;

/** Read the optional ARM64 engine's StubCode names in serialization order. */
final class DartEngineStubs {
  private static final Pattern NAME = Pattern.compile("[A-Z][A-Za-z0-9_]*");
  private static final int RELATIVE = 1027; // R_AARCH64_RELATIVE

  static List<String> read(String executable, String hash) {
    if (executable == null || executable.isBlank()) return List.of();
    try {
      Path engine = Path.of(executable).resolveSibling("libflutter.so");
      if (!Files.isRegularFile(engine) || Files.size(engine) > 128L << 20) return List.of();
      return decode(Files.readAllBytes(engine), hash);
    } catch (IOException | java.nio.file.InvalidPathException ignored) {
      return List.of();
    }
  }

  static List<String> decode(byte[] image, String hash) {
    var data = ByteBuffer.wrap(image).order(ByteOrder.LITTLE_ENDIAN);
    if (image.length < 64 || data.getInt(0) != 0x464c457f || data.get(4) != 2
        || data.get(5) != 1 || data.getShort(18) != 183) return List.of();
    // The hash only pairs the optional file. Snapshot layout selection is independent.
    String bytes = new String(image, StandardCharsets.ISO_8859_1);
    if (hash.equals("0".repeat(32)) || !bytes.contains(hash + "\0")) return List.of();
    List<String> result = List.of();
    for (int p = 0; p <= image.length - 24; p += 4) {
      int size = data.getInt(p);
      List<String> candidate;
      if (size >= 4 && size <= 4096 && size % 4 == 0 && size < image.length - p
          && first(bytes, p + size)) {
        candidate = offsets(data, bytes, p, size);
      } else if (data.getLong(p + 8) == RELATIVE && first(bytes, data.getLong(p + 16))) {
        candidate = relocations(data, bytes, p);
      } else {
        continue;
      }
      if (!candidate.contains("JumpToFrame") || !candidate.contains("WriteBarrier")
          || !candidate.contains("AllocateArray") || !candidate.contains("StackOverflowSharedWithFPURegs")
          || new HashSet<>(candidate).size() != candidate.size()) continue;
      if (!result.isEmpty() && !result.equals(candidate)) return List.of();
      result = candidate;
    }
    return result;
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
    return names.getLast().equals("UnknownDartCode") ? names : List.of();
  }

  // Older StubCodeEntry { Code*, const char* }. Each name has one ELF64 Rela
  // record. Only accept the observed zero-based read-only segment mapping.
  private static List<String> relocations(ByteBuffer data, String bytes, int start) {
    long target = data.getLong(start);
    if (start >= 24 && data.getLong(start - 16) == RELATIVE
        && data.getLong(start - 24) == target - 16
        && first(bytes, data.getLong(start - 8))) return List.of();
    var names = new ArrayList<String>();
    for (int p = start; p <= data.limit() - 24; p += 24, target += 16) {
      if (data.getLong(p) != target || data.getLong(p + 8) != RELATIVE) break;
      String name = nameAt(bytes, data.getLong(p + 16));
      if (name == null) break;
      names.add(name);
      if (name.equals("UnknownDartCode")) return names;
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
