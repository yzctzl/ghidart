/** Prefer matching b4a data, enriched by L2 objects and independent L1 ABI analysis. */
package ghidart.importer;

import ghidart.analysis.DartAnalysisLog;
import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.framework.options.Options;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Program;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** Imports a sidecar on request or as the first stage of Dart startup analysis. */
public final class B4aImportAnalyzer extends AbstractAnalyzer {
  private final DartAotAnalyzer source = new DartAotAnalyzer();

  public B4aImportAnalyzer() {
    super("Dart b4a Import", "Import b4a names, layouts, pool/Thread observations and Listing-only annotations.",
        AnalyzerType.BYTE_ANALYZER);
    setPriority(AnalysisPriority.DISASSEMBLY.before().before().before());
    setSupportsOneTimeAnalysis();
    setDefaultEnablement(false);
  }

  @Override
  public boolean getDefaultEnablement(Program program) {
    // The startup analyzer chooses between L3 and L2.
    return false;
  }

  @Override
  public boolean canAnalyze(Program program) {
    return source.canAnalyze(program);
  }

  @Override
  public void registerOptions(Options options, Program program) {
    source.registerOptions(options, program);
  }

  @Override
  public void optionsChanged(Options options, Program program) {
    source.optionsChanged(options, program);
  }

  @Override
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
