package ghidart.analysis;

import ghidart.importer.B4aImportAnalyzer;
import ghidart.importer.B4aImporter;
import ghidart.snapshot.DartSnapshotAnalyzer;
import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.AddressSetView;
import ghidra.framework.model.TransactionInfo;
import ghidra.program.model.listing.Program;
import ghidra.program.util.GhidraProgramUtilities;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** Chooses one source of Dart boundaries before the native instruction analyzers run. */
public final class DartStartupAnalyzer extends AbstractAnalyzer {
  public static final String NAME = "Dart Startup Analysis";
  private static final String STATUS = "startupAnalysis";

  public DartStartupAnalyzer() {
    super(NAME, "Prefer matching b4a data, then an AOT snapshot, then bounded machine code.",
        AnalyzerType.BYTE_ANALYZER);
    setPriority(AnalysisPriority.DISASSEMBLY.before().before().before().before());
    setDefaultEnablement(true);
    setSupportsOneTimeAnalysis();
  }

  @Override
  public boolean canAnalyze(Program program) {
    return "AARCH64:LE:64:dart".equals(program.getLanguageID().toString());
  }

  public static boolean hasResults(Program program) {
    var properties = program.getUsrPropertyManager();
    var l1 = properties.getStringPropertyMap("ghidart.L1.functions");
    return !status(program).isEmpty()
        || B4aImporter.isImported(program)
        || properties.getStringPropertyMap("ghidart.L2.objects.v1") != null
        || l1 != null && l1.getSize() != 0;
  }

  public static String status(Program program) {
    return program.getOptions("ghidart").getString(STATUS, "");
  }

  @Override
  public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
      throws CancelledException {
    if (hasResults(program)) return true;
    var options = program.getOptions(Program.ANALYSIS_PROPERTIES);
    var b4a = new B4aImportAnalyzer();
    b4a.optionsChanged(options.getOptions(b4a.getName()), program);

    try (var output = new DartAnalysisLog(program, log)) {
      var messages = output.messages();
      if (b4a.importSidecar(program, monitor, messages, false)) {
        finish(program, "L3", monitor);
        return true;
      }

      // A publication failure can abort the enclosing Ghidra analysis transaction.
      // No further writes can be published in that transaction.
      var transaction = program.getCurrentTransactionInfo();
      if (program.hasTerminatedTransaction() || (transaction != null
          && transaction.getStatus() == TransactionInfo.Status.NOT_DONE_BUT_ABORTED)) {
        messages.appendMsg(NAME, "Publication was rolled back. Run Dart AOT Objects separately.");
        return false;
      }
      var snapshot = new DartSnapshotAnalyzer();
      snapshot.optionsChanged(options.getOptions(snapshot.getName()), program);
      monitor.setMessage("Reading Dart AOT snapshot");
      snapshot.analyze(program, monitor, messages);
      var properties = program.getUsrPropertyManager();
      if (properties.getStringPropertyMap("ghidart.L2.objects.v1") != null) {
        finish(program, "L2", monitor);
      } else {
        var l1 = properties.getStringPropertyMap("ghidart.L1.functions");
        if (l1 != null && l1.getSize() != 0) {
          finish(program, "L1", monitor);
        } else {
          messages.appendMsg(NAME, "No Dart function ranges recovered. Use One Shot with a "
              + "matching b4a export or select a confirmed Dart executable region.");
        }
      }
      return true;
    }
  }

  private static void finish(Program program, String source, TaskMonitor monitor)
      throws CancelledException {
    monitor.checkCancelled();
    program.getOptions("ghidart").setString(STATUS, source);
    GhidraProgramUtilities.markProgramAnalyzed(program);
  }
}
