package ghidart.analysis;

import ghidart.importer.B4aImporter;
import ghidra.app.plugin.core.function.StackVariableAnalyzer;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Program;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** Keep native Stack analysis outside functions owned by a Dart boundary source.
 * The native decompiler recovers managed x15 locals and parameters on demand;
 * another whole-image symbolic pass is costly and can exhaust symbolic spaces.
 * This filter does not mark a managed stack as analyzed or alter its variables.
 * The official Stack analyzer remains available for manual selected analyses.
 */
public final class DartNativeStackAnalyzer extends ghidra.app.services.AbstractAnalyzer {
  private final StackVariableAnalyzer nativeStack = new StackVariableAnalyzer();

  public DartNativeStackAnalyzer() {
    super("Dart Native Stack", "Run native Stack outside recovered Dart functions.",
        ghidra.app.services.AnalyzerType.FUNCTION_ANALYZER);
    setPriority(nativeStack.getPriority());
    setDefaultEnablement(true);
    // Manual native diagnostics remain available through Ghidra's official analyzers.
  }

  @Override
  public void registerOptions(ghidra.framework.options.Options options, Program program) {
    nativeStack.registerOptions(options, program);
  }

  @Override
  public void optionsChanged(ghidra.framework.options.Options options, Program program) {
    nativeStack.optionsChanged(options, program);
  }

  @Override
  public boolean canAnalyze(Program program) {
    return "AARCH64:LE:64:dart".equals(program.getLanguageID().toString());
  }

  /** Identity comes from retained boundaries, not display names or ABI guesses. */
  public static AddressSet nativeEntries(Program program, AddressSetView selection,
      TaskMonitor monitor) throws CancelledException {
    var result = new AddressSet();
    var properties = program.getUsrPropertyManager();
    var l1 = properties.getStringPropertyMap("ghidart.L1.functions");
    var entries = properties.getStringPropertyMap("ghidart.codeEntries");
    var exported = properties.getStringPropertyMap(B4aImporter.CODE_FACTS);
    var functions = program.getFunctionManager().getFunctionsOverlapping(selection);
    while (functions.hasNext()) {
      var function = functions.next();
      monitor.checkCancelled();
      var entry = function.getEntryPoint();
      if (function.isExternal() || function.isThunk()
          || l1 != null && l1.hasProperty(entry)
          || entries != null && entries.hasProperty(entry)
          || exported != null && exported.hasProperty(entry)) continue;
      result.add(entry);
    }
    return result;
  }

  @Override
  public boolean added(Program program, AddressSetView selection, TaskMonitor monitor,
      MessageLog log) throws CancelledException {
    var nativeFunctions = nativeEntries(program, selection, monitor);
    return nativeFunctions.isEmpty() || nativeStack.added(program, nativeFunctions, monitor, log);
  }
}
