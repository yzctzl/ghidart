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
import java.util.Collections;
import java.util.List;

/** Offline regression for paired ARM64 fixtures with different snapshot hashes. */
public class EngineRootsTest {
  public static void main(String[] args) throws Exception {
    if (args.length < 2) throw new IllegalArgumentException("provide at least two paired images");
    for (String file : args) {
      var image = Files.readAllBytes(Path.of(file));
      String bytes = new String(image, StandardCharsets.ISO_8859_1);
      int start = bytes.indexOf("\u00f5\u00f5\u00dc\u00dc");
      var data = Arrays.copyOfRange(image, start, image.length);
      boolean vm = bytes.contains("_kDartVmSnapshotData");
      var header = DartSnapshotHeader.inspect(data, 0, vm);
      var names = DartEngineStubs.read(file, header.snapshotHash, DartTarget.ARM64);
      if (names.isEmpty()) throw new AssertionError("engine not recognized " + file);
      for (String other : args) {
        if (!other.equals(file) && !DartEngineStubs.read(other, header.snapshotHash, DartTarget.ARM64).isEmpty())
          throw new AssertionError("unrelated engine accepted " + other);
      }
      var profile = DartVersionProfile.forVersion(vm ? "3.11.5" : "3.13.3");
      var original = DartClusterParser.parseSnapshot(data, DartSnapshotHeader.parse(data, 0, profile, vm),
          profile, null, () -> false,
          vm ? List::of : () -> { throw new AssertionError("unnecessary engine read"); });
      if (vm) {
        var named = parse(data, true, profile, names).roots.references();
        var indexed = original.roots.references();
        for (int i = 0; i < names.size(); i++) {
          if (!indexed.get("stub[" + i + "]").equals(named.get("stub." + names.get(i))))
            throw new AssertionError("unshifted VM stub mismatch at " + i);
        }
      }
      var refs = original.roots.references();
      // Remove or duplicate a serialized predefined symbol. Preserve the image
      // alignment and every following reference, including the character suffix.
      var stream = new DartStream(data, original.fillEndOffset);
      for (String key : refs.keySet()) {
        if (key.startsWith("symbol.")) break;
        stream.readRef(false);
      }
      int first = stream.position();
      stream.readRef(false);
      int next = stream.position();
      int width = next - first;
      for (int delta : new int[] {-width, width}) {
        var changed = data.clone();
        int end = original.roots.endOffset();
        System.arraycopy(data, next, changed, next + delta, end - next);
        if (delta > 0) System.arraycopy(data, first, changed, next, width);
        ByteBuffer.wrap(changed).order(ByteOrder.LITTLE_ENDIAN).putLong(4, end - 4L + delta);
        try {
          parse(changed, vm, profile, List.of());
          throw new AssertionError("unverified shift accepted");
        } catch (IOException expected) {
          // Without a matching engine we cannot verify the shifted table.
        }
        var recovered = parse(changed, vm, profile, names).roots;
        var slots = refs.entrySet().stream().filter(e -> e.getKey().startsWith("stub")).toList();
        if (slots.size() != names.size()) throw new AssertionError("stub count changed");
        for (int i = 0; i < names.size(); i++) {
          if (!slots.get(i).getValue().equals(recovered.references().get("stub." + names.get(i))))
            throw new AssertionError("wrong stub slot " + i);
        }
        if (!vm) {
          var reordered = new ArrayList<>(names);
          Collections.swap(reordered, 0, names.indexOf("LazyCompile"));
          try {
            parse(changed, false, profile, reordered);
            throw new AssertionError("conflicting stub table accepted");
          } catch (IOException expected) {
            // The independent Code anchor must reject a shifted table.
          }
        }
        for (var entry : refs.entrySet()) {
          if (!entry.getKey().startsWith("symbol.") && !entry.getKey().startsWith("stub")
              && !entry.getValue().equals(recovered.references().get(entry.getKey())))
            throw new AssertionError("shifted " + entry.getKey());
        }
        if (!Arrays.equals(original.roots.dispatchCodeIndices(), recovered.dispatchCodeIndices()))
          throw new AssertionError("dispatch table changed");
      }
      System.out.println(file + " passed, " + names.size() + " stub roles");
    }
  }

  private static DartClusterParser.Result parse(byte[] data, boolean vm,
      DartVersionProfile profile, List<String> names) throws IOException {
    return DartClusterParser.parseSnapshot(data, DartSnapshotHeader.parse(data, 0, profile, vm),
        profile, null, () -> false, () -> names);
  }
}
