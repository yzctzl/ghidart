package ghidart.datatype;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Set;

/** Publish validated file-backed characters from either snapshot or export metadata. */
public final class DartStrings {
  private DartStrings() {}

  /** ELF object symbols describe storage; their undefined arrays are not object types. */
  public static void prepareSnapshotData(Program program, Address start, long extent, TaskMonitor monitor)
      throws CancelledException {
    var listing = program.getListing();
    var data = listing.getDefinedDataAt(start);
    if (data == null || !ghidra.program.model.data.Undefined.isUndefinedArray(data.getDataType())) return;
    if (data.getLength() > extent) return;
    for (var symbol : program.getSymbolTable().getSymbols(start)) {
      if (symbol.getSource() != SourceType.IMPORTED) continue;
      String name = symbol.getName().replaceFirst("^_+", "");
      if (!Set.of("kDartVmSnapshotData", "kDartIsolateSnapshotData", "kDartSnapshotData").contains(name)) continue;
      // Clear only the loader's raw placeholder, after validation and
      // inside the publication transaction. Labels, bytes and references stay.
      monitor.setMessage("Preserving references in raw Dart snapshot data");
      var references = program.getReferenceManager();
      var saved = new ArrayList<ghidra.program.model.symbol.Reference>();
      var region = new ghidra.program.model.address.AddressSet(data.getMinAddress(), data.getMaxAddress());
      for (var address : references.getReferenceSourceIterator(region, true)) {
        monitor.checkCancelled();
        java.util.Collections.addAll(saved, references.getReferencesFrom(address));
      }
      monitor.initialize(data.getLength(), "Clearing raw Dart snapshot placeholder");
      listing.clearCodeUnits(data.getMinAddress(), data.getMaxAddress(), false, monitor);
      for (var reference : saved) references.addReference(reference);
      return;
    }
  }

  public static boolean defineString(Program program, Address payload, int length, boolean latin1)
      throws IOException {
    var listing = program.getListing();
    var existing = listing.getDefinedDataContaining(payload);
    if (existing != null) {
      return existing.getAddress().equals(payload)
          && existing.hasStringValue() && existing.getLength() == length;
    }
    if (listing.getInstructionContaining(payload) != null) return false;
    var region = new ghidra.program.model.address.AddressSet(payload, payload.add(length - 1));
    if (listing.getInstructions(region, true).hasNext() || listing.getDefinedData(region, true).hasNext()) return false;
    try {
      listing.createData(payload, latin1 ? new DartLatin1DataType() : new DartUtf16DataType(), length);
      return true;
    } catch (ghidra.program.model.util.CodeUnitInsertionException e) {
      throw new IOException("string data insertion failed", e);
    }
  }
}
