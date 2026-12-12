package ghidart.analysis;

import ghidra.framework.options.Options;
import ghidra.program.model.listing.Program;
import java.util.List;

/** Persistent option names and migration. Reading function settings must not
 * construct an analyzer or depend on a UI task.
 */
public final class DartOptions {
  private DartOptions() {}

  public static final String FUNCTIONS = "ghidart.Function Analysis";
  public static final String ABI_ONLY = "Only recover ABI";
  public static final String ABI_FIRST = "Recover ABI before value analysis";
  public static final String TIMEOUT = "Decompiler timeout (seconds)";
  public static final String POOL_NAMES = "Name L2 pool values";
  public static final String THREAD_NAMES = "Name THR values";
  public static final String HEAP_NAMES = "Name heap-base expressions";
  public static final String MEMORY_OPTION = "Infer observed memory shapes";
  public static final String METADATA_OPTION = "b4a.json path";
  public static final String PARENT_FILE = "Parent AOT file";
  public static final String ENTRY_OPTION = "Confirmed entry addresses";
  public static final String SCAN_OPTION = "Scan unreferenced entries";

  public static int timeout(Options options) {
    return Math.max(1, Math.min(300, options.getInt(TIMEOUT, 20)));
  }

  static void registerValues(Options options) {
    options.registerOption(ABI_FIRST, true, null,
        "Recover physical ABI first, then apply proved object types in call-graph order.");
    options.registerOption(TIMEOUT, 20, null,
        "Maximum native decompiler time per function (1–300 seconds). "
            + "Timed-out functions are reported without inferred facts.");
    options.registerOption(POOL_NAMES, true, null,
        "Name unambiguous local pool loads using validated L2 slot references; does not fold snapshot values.");
    options.registerOption(THREAD_NAMES, true, null,
        "Name unambiguous THR loads from proved field references; no runtime values are assumed.");
    options.registerOption(HEAP_NAMES, false, null,
        "Name exact HBS << 32 expressions using native local symbols; no P-code replacement.");
  }

  static void registerAbi(Options options) {
    options.registerOption(MEMORY_OPTION, false, null,
        "Infer access shapes for recovered parameters used only as memory addresses. "
            + "These are observed offsets, not Dart class layouts.");
  }

  public static Options functionOptions(Program program) {
    var options = program.getOptions(FUNCTIONS);
    registerValues(options);
    registerAbi(options);
    options.registerOption(ABI_ONLY, false, null, "Recover only physical parameters, results and helper contracts.");
    var analysis = program.getOptions(Program.ANALYSIS_PROPERTIES);
    copy(program, analysis.getOptions("Dart Value Uses"), options, List.of(ABI_FIRST,
        TIMEOUT, POOL_NAMES, THREAD_NAMES, HEAP_NAMES));
    copy(program, analysis.getOptions("Dart ABI"), options, List.of(MEMORY_OPTION));
    return options;
  }

  static void copy(Program program, Options old, Options target, List<String> names) {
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
}
