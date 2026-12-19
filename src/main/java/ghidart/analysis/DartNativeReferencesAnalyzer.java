package ghidart.analysis;

import ghidart.target.DartTarget;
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

  private final ConstantPropagationAnalyzer x86 = new ghidra.app.plugin.core.analysis.X86Analyzer();

  private ConstantPropagationAnalyzer delegate(Program program) {
    return DartTarget.of(program) == DartTarget.X64 ? x86 : nativeReferences;
  }

  public DartNativeReferencesAnalyzer() {
    super("Dart Native References", "Run native constant references outside recovered Dart functions.",
        AnalyzerType.INSTRUCTION_ANALYZER);
    setPriority(nativeReferences.getPriority());
    setDefaultEnablement(true);
    // Manual native diagnostics remain available through Ghidra's official analyzers.
  }

  @Override
  public boolean canAnalyze(Program program) {
    if (!DartTarget.supports(program)) return false;
    delegate(program).canAnalyze(program);
    return true;
  }

  @Override
  public void registerOptions(Options options, Program program) {
    delegate(program).registerOptions(options, program);
  }

  @Override
  public void optionsChanged(Options options, Program program) {
    delegate(program).optionsChanged(options, program);
  }

  @Override
  public boolean added(Program program, AddressSetView selection, TaskMonitor monitor,
      MessageLog log) throws CancelledException {
    var bodies = new AddressSet();
    var entries = DartNativeStackAnalyzer.nativeEntries(program, selection, monitor);
    for (var entry : entries.getAddresses(true)) {
      bodies.add(program.getFunctionManager().getFunctionAt(entry).getBody());
    }
    return bodies.isEmpty() || delegate(program).added(program, bodies, monitor, log);
  }
}
