package ghidart.analysis;

import ghidart.importer.B4aImportAnalyzer;
import ghidart.snapshot.DartSnapshotAnalyzer;
import ghidra.framework.options.Options;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Program;
import java.util.List;

/** Shared configuration and explicit scopes for menu tasks and scripts.
 * This is not an Analyzer: per-function controls must not appear in the import
 * analysis checklist or subscribe to automatic function-created events.
 */
public final class DartAnalysisTasks {
  public static final String FUNCTIONS = "ghidart.Function Analysis";
  public static final String ABI_ONLY = "Only recover ABI";

  private DartAnalysisTasks() {}

  public static Options programOptions(Program program) {
    var analysis = program.getOptions(Program.ANALYSIS_PROPERTIES);
    var options = analysis.getOptions(DartStartupAnalyzer.NAME);
    new DartStartupAnalyzer().registerOptions(options, program);
    copy(program, analysis.getOptions(new B4aImportAnalyzer().getName()), options, List.of("b4a.json path"));
    copy(program, analysis.getOptions(new DartSnapshotAnalyzer().getName()), options, List.of("Parent AOT file"));
    return options;
  }

  public static Options functionOptions(Program program) {
    var options = program.getOptions(FUNCTIONS);
    new DartValueAnalyzer().registerOptions(options, program);
    new DartAbiAnalyzer().registerOptions(options, program);
    options.registerOption(ABI_ONLY, false, null, "Recover only physical parameters, results and helper contracts.");
    var analysis = program.getOptions(Program.ANALYSIS_PROPERTIES);
    copy(program, analysis.getOptions("Dart Value Uses"), options, List.of("Recover ABI before value analysis",
        "Decompiler timeout (seconds)", "Name L2 pool values", "Name THR values", "Name heap-base expressions"));
    copy(program, analysis.getOptions("Dart ABI"), options, List.of("Infer observed memory shapes"));
    return options;
  }

  private static void copy(Program program, Options old, Options target, List<String> names) {
    // Read old settings once, before the user saves the consolidated controls.
    var metadata = program.getOptions("ghidart");
    String marker = "settingsMigration." + target.getName() + "." + old.getName();
    if (metadata.getBoolean(marker, false)) return;
    for (String name : names) if (old.contains(name)) {
      Object value = old.getObject(name, null);
      if (value != null) target.putObject(name, value);
    }
    metadata.setBoolean(marker, true);
  }

  public static boolean analyzeFunctions(Program program, AddressSetView entries,
      ghidra.util.task.TaskMonitor monitor, ghidra.app.util.importer.MessageLog log)
      throws ghidra.util.exception.CancelledException {
    if (entries.isEmpty()) {
      log.appendMsg("Dart Function Analysis", "No functions selected; no analysis was run.");
      return false;
    }
    var options = functionOptions(program);
    if (options.getBoolean(ABI_ONLY, false)) {
      var scope = new AddressSet();
      for (var entry : entries.getAddresses(true)) {
        var function = program.getFunctionManager().getFunctionAt(entry);
        if (function != null) scope.add(DartAbiAnalyzer.localCallGraph(program, function, monitor, log));
      }
      var abi = new DartAbiAnalyzer();
      abi.optionsChanged(options, program);
      return abi.added(program, scope, monitor, log);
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
