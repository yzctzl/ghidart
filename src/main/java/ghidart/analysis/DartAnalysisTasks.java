package ghidart.analysis;

import ghidart.importer.B4aImportAnalyzer;
import ghidart.snapshot.DartSnapshotAnalyzer;
import ghidra.app.util.importer.MessageLog;
import ghidra.framework.options.Options;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import java.util.ArrayList;
import java.util.List;

/** Shared configuration and explicit scopes for menu tasks and scripts.
 * This is not an Analyzer: per-function controls must not appear in the import
 * analysis checklist or subscribe to automatic function-created events.
 */
public final class DartAnalysisTasks {
  public static final String FUNCTIONS = DartOptions.FUNCTIONS;
  public static final String ABI_ONLY = DartOptions.ABI_ONLY;

  public enum Task {
    PROGRAM("Analyze Dart Program"),
    FUNCTIONS("Analyze Dart Functions"),
    SETTINGS("Dart Analysis Settings"),
    BOUNDARIES("Import b4a Boundaries Only"),
    MACHINE("Recover Functions from Machine Code"),
    B4A("Import b4a Information"),
    SNAPSHOT("Refresh Snapshot Objects");

    public final String title;
    Task(String title) { this.title = title; }
  }

  private DartAnalysisTasks() {}

  public static Options machineOptions(Program program) {
    return program.getOptions(Program.ANALYSIS_PROPERTIES).getOptions(DartFunctionAnalyzer.NAME);
  }

  /** Run within the caller's transaction. Menu and headless callers share
   * option migration, selection boundaries and the same analysis stages.
   */
  public static boolean run(Task task, Program program, AddressSetView entries,
      TaskMonitor monitor, MessageLog log) throws CancelledException {
    return switch (task) {
      case PROGRAM -> DartStartupAnalyzer.analyzeProgram(program, monitor, log);
      case FUNCTIONS -> analyzeFunctions(program, entries, monitor, log);
      case B4A -> {
        var importer = new B4aImportAnalyzer();
        importer.optionsChanged(programOptions(program), program);
        yield importer.added(program, program.getMemory(), monitor, log);
      }
      case SNAPSHOT -> {
        var snapshot = new DartSnapshotAnalyzer();
        snapshot.optionsChanged(programOptions(program), program);
        yield snapshot.added(program, program.getMemory(), monitor, log);
      }
      case BOUNDARIES -> {
        var boundaries = new ghidart.importer.DartAotAnalyzer();
        boundaries.optionsChanged(programOptions(program), program);
        yield boundaries.added(program, program.getMemory(), monitor, log);
      }
      case MACHINE -> {
        if (entries.isEmpty()) {
          log.appendMsg(task.title, "Select a confirmed executable code region first.");
          yield false;
        }
        var functions = new DartFunctionAnalyzer();
        functions.optionsChanged(machineOptions(program), program);
        yield functions.added(program, entries, monitor, log);
      }
      case SETTINGS -> throw new IllegalArgumentException("Settings are not an analysis task");
    };
  }

  public static Options programOptions(Program program) {
    var analysis = program.getOptions(Program.ANALYSIS_PROPERTIES);
    var options = analysis.getOptions(DartStartupAnalyzer.NAME);
    new DartStartupAnalyzer().registerOptions(options, program);
    DartOptions.copy(program, analysis.getOptions(new B4aImportAnalyzer().getName()), options, List.of(DartOptions.METADATA_OPTION));
    DartOptions.copy(program, analysis.getOptions(new DartSnapshotAnalyzer().getName()), options, List.of(DartOptions.PARENT_FILE));
    return options;
  }

  public static Options functionOptions(Program program) {
    return DartOptions.functionOptions(program);
  }

  public static boolean analyzeFunctions(Program program, AddressSetView entries,
      TaskMonitor monitor, MessageLog log) throws CancelledException {
    if (entries.isEmpty()) {
      log.appendMsg("Dart Function Analysis", "No functions selected; no analysis was run.");
      return false;
    }
    var options = functionOptions(program);
    if (options.getBoolean(ABI_ONLY, false)) {
      var roots = new ArrayList<Function>();
      for (var entry : entries.getAddresses(true)) {
        monitor.checkCancelled();
        var function = program.getFunctionManager().getFunctionAt(entry);
        if (function != null) roots.add(function);
      }
      return DartAbiAnalyzer.prepareSelection(program, roots, options, monitor, log);
    }
    var values = new DartValueAnalyzer();
    values.optionsChanged(options, program);
    return values.analyzeFunctions(program, entries, monitor, log);
  }

  /** No selection means the current function, never all program memory. */
  public static AddressSet functionEntries(Program program, AddressSetView selection,
      Address location, boolean all) {
    var entries = new AddressSet();
    if (all || selection != null && !selection.isEmpty()) {
      var functions = all ? program.getFunctionManager().getFunctions(true)
          : program.getFunctionManager().getFunctionsOverlapping(selection);
      while (functions.hasNext()) {
        var function = functions.next();
        if (!function.isExternal() && !function.isThunk()) entries.add(function.getEntryPoint());
      }
    } else if (location != null) {
      var function = program.getFunctionManager().getFunctionContaining(location);
      if (function != null && !function.isExternal() && !function.isThunk())
        entries.add(function.getEntryPoint());
    }
    return entries;
  }
}
