package ghidart.snapshot;

import ghidart.target.DartTarget;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Decode serialized AOT {@code PcDescriptors} and indexed {@code ExceptionHandlers}
 * tables to map each try-protected call return PC to its catch handler PC.
 *
 * <p>In Dart AOT snapshots (verified across SDK 2.10–3.14, ARM64 and x64,
 * compressed and uncompressed), each {@code PcDescriptors} record consists of
 * two SLEB128 integers: {@code kind_and_metadata} (where
 * {@code try_index = ((kind_and_metadata >>> 3) & 0x3ff) - 1}) and a delta
 * {@code pc_offset} relative to the {@code Code} payload start.
 */
public final class DartExceptionHandlers {
  private static final int TRY_INDEX_SHIFT = 3;
  private static final long TRY_INDEX_MASK = 0x3ffL;

  private DartExceptionHandlers() {}

  public record TrySite(long returnPcOffset, int tryIndex) {}

  /** Decode all records with a valid non-negative {@code tryIndex} from an AOT
   * {@code PcDescriptors} byte payload. Stops cleanly on malformed SLEB128 data.
   */
  public static List<TrySite> decodePcDescriptors(byte[] data, int offset, int length) {
    if (data == null || offset < 0 || length <= 0 || offset > data.length - length) {
      return List.of();
    }
    var result = new ArrayList<TrySite>();
    int pos = offset;
    int end = offset + length;
    long pcOffset = 0;
    long[] out = new long[1];
    while (pos < end) {
      pos = readSleb128(data, pos, end, out);
      if (pos < 0 || pos >= end) break;
      long kindAndMeta = out[0];
      pos = readSleb128(data, pos, end, out);
      if (pos < 0) break;
      pcOffset += out[0];
      int tryIndex = (int) (((kindAndMeta >>> TRY_INDEX_SHIFT) & TRY_INDEX_MASK) - 1L);
      if (tryIndex >= 0 && pcOffset > 0) {
        result.add(new TrySite(pcOffset, tryIndex));
      }
    }
    return result;
  }

  /** Resolve all validated {@code returnPc -> handlerPc} pairs (as byte offsets
   * from the snapshot instructions base) across all local {@code Code} entries.
   */
  public static Map<Long, Long> resolveTrySites(DartClusterParser.Result objects,
      byte[] snapshotBytes, DartInstructionsTable table, DartTarget target) {
    if (objects == null || snapshotBytes == null || table == null) return Map.of();
    int pcDescCid = objects.profile.cids.pcDescriptors;
    if (pcDescCid <= 0) return Map.of();
    var bySlot = new LinkedHashMap<Integer, DartInstructionsTable.CodeRange>();
    for (var range : table.uniqueRanges) {
      for (int slot : range.slots) bySlot.put(slot, range);
    }
    var result = new LinkedHashMap<Long, Long>();
    for (var code : objects.codes) {
      if (code.clusterIndex < 0 || code.exceptionRef <= 0) continue;
      int slot = code.clusterIndex + table.firstEntryWithCode;
      var range = bySlot.get(slot);
      if (range == null || range.size <= 0) continue;

      var ehObj = objects.object(code.exceptionRef);
      if (ehObj == null || ehObj.scalars().length < 6) continue;
      long[] ehScalars = ehObj.scalars();
      int handlerCount = (ehScalars.length - 1) / 5;
      if (handlerCount <= 0) continue;

      var pcDesc = findPcDescriptors(objects, code.refId, pcDescCid);
      if (pcDesc == null || pcDesc.dataOffset() < 0 || pcDesc.dataLength() <= 0) continue;

      var sites = decodePcDescriptors(snapshotBytes, pcDesc.dataOffset(), pcDesc.dataLength());
      for (var site : sites) {
        if (site.tryIndex() < 0 || site.tryIndex() >= handlerCount) continue;
        if (site.returnPcOffset() <= 0 || site.returnPcOffset() > range.size) continue;
        long handlerOff = ehScalars[1 + site.tryIndex() * 5];
        if (handlerOff < 0 || handlerOff >= range.size || !target.aligned(handlerOff)) continue;
        result.putIfAbsent(range.pcOffset + site.returnPcOffset(), range.pcOffset + handlerOff);
      }
    }
    return result;
  }

  private static DartClusterParser.ObjectData findPcDescriptors(
      DartClusterParser.Result objects, int codeRefId, int pcDescCid) {
    var codeObj = objects.object(codeRefId);
    if (codeObj == null) return null;
    for (int ref : codeObj.references()) {
      if (ref <= 0) continue;
      var candidate = objects.object(ref);
      if (candidate != null && candidate.cid() == pcDescCid) return candidate;
    }
    return null;
  }

  private static int readSleb128(byte[] data, int pos, int end, long[] out) {
    long value = 0;
    int shift = 0;
    while (pos < end) {
      int b = data[pos++] & 0xff;
      value |= ((long) (b & 0x7f)) << shift;
      shift += 7;
      if ((b & 0x80) == 0) {
        if (shift < 64 && (b & 0x40) != 0) {
          value |= -(1L << shift);
        }
        out[0] = value;
        return pos;
      }
      if (shift >= 64) return -1;
    }
    return -1;
  }
}
