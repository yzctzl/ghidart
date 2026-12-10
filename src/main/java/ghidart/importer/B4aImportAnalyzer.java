/** Prefer matching b4a data, enriched by L2 objects and independent L1 ABI analysis. */
package ghidart.importer;

import ghidart.analysis.DartAnalysisLog;
import ghidra.app.util.importer.MessageLog;
import ghidra.framework.options.Options;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Program;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** Imports a sidecar on request or as the first stage of Dart startup analysis. */
public final class B4aImportAnalyzer {
  private final DartAotAnalyzer source = new DartAotAnalyzer();

  public String getName() { return "Dart b4a Import"; }

  public boolean getDefaultEnablement(Program program) {
    // The startup analyzer chooses between L3 and L2.
    return false;
  }

  public boolean canAnalyze(Program program) {
    return source.canAnalyze(program);
  }

  public void registerOptions(Options options, Program program) {
    source.registerOptions(options, program);
  }

  public void optionsChanged(Options options, Program program) {
    source.optionsChanged(options, program);
  }

  public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
      throws CancelledException {
    try (var output = new DartAnalysisLog(program, log)) {
      return importSidecar(program, monitor, output.messages(), true);
    }
  }

  public boolean importSidecar(Program program, TaskMonitor monitor, MessageLog log,
      boolean reportMissing) throws CancelledException {
    try {
      var path = source.findMetadata(program);
      if (path.isEmpty()) {
        if (reportMissing) {
          log.appendMsg(getName(), "No b4a.json found. Set b4a.json path or place it beside the binary.");
        }
        return false;
      }
      B4aImporter.importFile(program, path.get(), monitor, log);
      return true;
    } catch (CancelledException e) {
      throw e;
    } catch (Exception e) {
      log.appendMsg(getName(), "Import rejected: " + e.getMessage());
      return false;
    }
  }
}
