package ghidart.analysis;

import ghidra.app.plugin.core.analysis.ConstantPropagationAnalyzer;
import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.framework.options.Options;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Program;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Keep native pointer speculation outside recovered Dart code.
 *
 * Managed PP/THR references and selected-function SSA use their own evidence;
 * the native symbolic engine otherwise repeats that work and can exhaust its
 * temporary address spaces on large managed functions. The official analyzer
 * remains available as an explicit One Shot analysis.
 */
public final class DartNativeReferencesAnalyzer extends AbstractAnalyzer {
  private final ConstantPropagationAnalyzer nativeReferences = new ConstantPropagationAnalyzer();

  public DartNativeReferencesAnalyzer() {
    super("Dart Native References", "Run native constant references outside recovered Dart functions.",
        AnalyzerType.INSTRUCTION_ANALYZER);
    setPriority(nativeReferences.getPriority());
    setDefaultEnablement(true);
    // Manual native diagnostics remain available through Ghidra's official analyzers.
  }

  @Override
  public boolean canAnalyze(Program program) {
    nativeReferences.canAnalyze(program);
    return "AARCH64:LE:64:dart".equals(program.getLanguageID().toString());
  }

  @Override
  public void registerOptions(Options options, Program program) {
    nativeReferences.registerOptions(options, program);
  }

  @Override
  public void optionsChanged(Options options, Program program) {
    nativeReferences.optionsChanged(options, program);
  }

  @Override
  public boolean added(Program program, AddressSetView selection, TaskMonitor monitor,
      MessageLog log) throws CancelledException {
    var bodies = new AddressSet();
    var entries = DartNativeStackAnalyzer.nativeEntries(program, selection, monitor);
    for (var entry : entries.getAddresses(true)) {
      bodies.add(program.getFunctionManager().getFunctionAt(entry).getBody());
    }
    return bodies.isEmpty() || nativeReferences.added(program, bodies, monitor, log);
  }
}
