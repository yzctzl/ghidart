package ghidart.analysis;

import ghidart.importer.B4aImportAnalyzer;
import ghidart.importer.B4aFacts;
import ghidart.snapshot.DartSnapshotAnalyzer;
import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.framework.options.Options;
import ghidra.framework.model.TransactionInfo;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Program;
import ghidra.program.util.GhidraProgramUtilities;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** The single automatic program task. Function decompilation remains explicit. */
public final class DartStartupAnalyzer extends AbstractAnalyzer {
  public static final String NAME = "Dart Program Analysis";
  private static final String STATUS = "startupAnalysis";
  private static final int PIPELINE_VERSION = 1;

  public DartStartupAnalyzer() {
    super(NAME, "Import matching b4a information, complement it with snapshot objects, and recover missing boundaries.",
        AnalyzerType.BYTE_ANALYZER);
    setPriority(AnalysisPriority.DISASSEMBLY.before().before().before().before());
    setDefaultEnablement(true);
  }

  @Override
  public boolean getDefaultEnablement(Program program) {
    return program.getOptions(Program.ANALYSIS_PROPERTIES)
        .getBoolean("Dart Startup Analysis", true);
  }

  @Override
  public boolean canAnalyze(Program program) {
    return "AARCH64:LE:64:dart".equals(program.getLanguageID().toString());
  }

  @Override
  public void registerOptions(Options options, Program program) {
    new B4aImportAnalyzer().registerOptions(options, program);
    new DartSnapshotAnalyzer().registerOptions(options, program);
  }

  public static boolean hasResults(Program program) {
    var properties = program.getUsrPropertyManager();
    var l1 = properties.getStringPropertyMap("ghidart.L1.functions");
    return B4aFacts.isImported(program)
        || properties.getStringPropertyMap(ghidart.snapshot.DartObjectGraph.FACTS) != null
        || l1 != null && l1.getSize() != 0;
  }

  public static String status(Program program) {
    return program.getOptions("ghidart").getString(STATUS, "");
  }

  @Override
  public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
      throws CancelledException {
    if (program.getOptions("ghidart").getInt("programPipeline", 0) == PIPELINE_VERSION
        && hasResults(program)) return true;
    return analyzeProgram(program, monitor, log);
  }

  /** Manual invocations deliberately bypass the automatic scheduling guard.
   * Individual publishers retain their own generations and user-edit protection.
   */
  public static boolean analyzeProgram(Program program, TaskMonitor monitor, MessageLog log)
      throws CancelledException {
    var options = DartAnalysisTasks.programOptions(program);
    var b4a = new B4aImportAnalyzer();
    b4a.optionsChanged(options, program);
    try (var output = new DartAnalysisLog(program, log)) {
      var messages = output.messages();
      boolean imported = b4a.importSidecar(program, monitor, messages, false);
      var transaction = program.getCurrentTransactionInfo();
      if (program.hasTerminatedTransaction() || transaction != null
          && transaction.getStatus() == TransactionInfo.Status.NOT_DONE_BUT_ABORTED) {
        messages.appendMsg(NAME, "Publication rolled back; no further stages were run. Retry Analyze Program.");
        return false;
      }
      var snapshot = new DartSnapshotAnalyzer();
      snapshot.optionsChanged(options, program);
      monitor.setMessage("Reading Dart AOT snapshot");
      snapshot.analyze(program, monitor, messages);
      monitor.checkCancelled();
      var properties = program.getUsrPropertyManager();
      boolean objects = properties.getStringPropertyMap(ghidart.snapshot.DartObjectGraph.FACTS) != null;
      String source = imported || B4aFacts.isImported(program)
          ? (objects ? "L3 + L2" : "L3") : objects ? "L2" : hasResults(program) ? "L1" : "";
      if (source.isEmpty()) {
        messages.appendMsg(NAME, "No Dart function ranges recovered. Use Advanced > Recover Functions from Machine Code with a confirmed code region.");
        return false;
      }
      program.getOptions("ghidart").setString(STATUS, source);
      program.getOptions("ghidart").setInt("programPipeline", PIPELINE_VERSION);
      GhidraProgramUtilities.markProgramAnalyzed(program);
      messages.appendMsg(NAME, "Program materials available: " + source + ". Function analysis remains on demand.");
      return true;
    }
  }
}
