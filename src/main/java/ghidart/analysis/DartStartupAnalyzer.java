package ghidart.analysis;

import ghidart.target.DartTarget;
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
  public static final int PIPELINE_VERSION = 3;

  public DartStartupAnalyzer() {
    super(NAME, "Read snapshot objects, add matching b4a information and recover missing boundaries.",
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
    return DartTarget.supports(program);
  }

  @Override
  public void registerOptions(Options options, Program program) {
    new B4aImportAnalyzer().registerOptions(options, program);
    new DartSnapshotAnalyzer().registerOptions(options, program);
  }

  public static boolean hasResults(Program program) {
    return !sources(program).isEmpty();
  }

  /** Recompute after manual stages too. An empty property map proves nothing. */
  public static String sources(Program program) {
    var properties = program.getUsrPropertyManager();
    var objects = properties.getStringPropertyMap(ghidart.snapshot.DartObjectGraph.FACTS);
    var l1 = properties.getStringPropertyMap("ghidart.L1.functions");
    var sources = new java.util.ArrayList<String>();
    if (objects != null && objects.getSize() > 0) sources.add("L2");
    if (program.getOptions("ghidart.L2").getInt("L2.tableRanges", 0) > 0) {
      sources.add("InstructionsTable");
    }
    if (B4aFacts.isImported(program)) sources.add("L3");
    if (l1 != null && l1.getSize() > 0) sources.add("L1");
    return String.join(" + ", sources);
  }

  public static String status(Program program) {
    return program.getOptions("ghidart").getString(STATUS, "");
  }

  @Override
  public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
      throws CancelledException {
    if (program.getOptions("ghidart").getInt("programPipeline", 0) == PIPELINE_VERSION
        && hasResults(program)
        && !DartSnapshotAnalyzer.needsUpgrade(program)) return true;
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
      var snapshot = new DartSnapshotAnalyzer();
      snapshot.optionsChanged(options, program);
      monitor.setMessage("Reading Dart AOT snapshot");
      var result = snapshot.publishSnapshot(program, monitor, messages);
      if (aborted(program, messages)) return false;
      monitor.checkCancelled();
      b4a.importSidecar(program, monitor, messages, false);
      if (aborted(program, messages)) return false;
      monitor.checkCancelled();
      result.recoverMissing(program, monitor, messages);
      monitor.checkCancelled();
      String source = sources(program);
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

  private static boolean aborted(Program program, MessageLog log) {
    var tx = program.getCurrentTransactionInfo();
    if (!program.hasTerminatedTransaction() && (tx == null
        || tx.getStatus() != TransactionInfo.Status.NOT_DONE_BUT_ABORTED)) return false;
    log.appendMsg(NAME, "Publication rolled back. Retry Analyze Program.");
    return true;
  }
}
