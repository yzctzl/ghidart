import ghidart.analysis.DartValueAnalyzer;
import ghidart.analysis.DartThreadAnalyzer;
import ghidart.listing.DartSlotViews;
import ghidart.target.DartTarget;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.script.GhidraScript;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Function;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.regex.Pattern;

/** Analyze and assert decompilation quality invariants on tests/fixtures/corpus.dart. */
public class VerifyDartCorpus extends GhidraScript {
  private static final Pattern EXTRAOUT = Pattern.compile("\\bextraout_[A-Za-z0-9_]+");
  private static final Pattern CONCAT = Pattern.compile("\\bCONCAT\\d+\\(");
  private static final Pattern FIELD = Pattern.compile("(?<!\\bTHR)(?<!field_table_values)->[A-Za-z0-9_]+");
  private static final Pattern RAW_PP = Pattern.compile("\\(PP\\s*\\+");
  private static final Pattern RAW_THR = Pattern.compile("\\(THR\\s*\\+");
  private static final Pattern EMPTY_RET_ASYNC = Pattern.compile("Stub_ReturnAsync[A-Za-z]*\\(\\)");
  private static final Pattern CLIB_POLLUTION = Pattern.compile("\\b(ssize_t|fd_set|timeval|__fd|__buf|__nbytes)\\b");

  private static void require(boolean ok, String message) {
    if (!ok) throw new AssertionError(message);
  }

  @Override
  protected void run() throws Exception {
    var functions = new ArrayList<Function>();
    for (var f : currentProgram.getFunctionManager().getFunctions(true)) {
      String full = f.getName(true);
      if (full.contains("corpus.dart::") && !f.getName().equals("main")) {
        functions.add(f);
      }
    }
    functions.sort(Comparator.comparing(f -> f.getName(true)));
    require(!functions.isEmpty(), "No corpus.dart functions found in program");
    var selected = new AddressSet();
    for (var f : functions) selected.add(f.getEntryPoint());
    var log = new MessageLog();
    require(new DartValueAnalyzer().analyzeFunctions(currentProgram, selected, monitor, log),
        "DartValueAnalyzer failed: " + log);

    int totalExtraout = 0;
    int totalConcat = 0;
    int totalFields = 0;
    int totalRawPp = 0;
    int totalRawThr = 0;
    int totalEmptyRetAsync = 0;
    int totalClib = 0;
    int analyzed = 0;
    boolean sawBuildUrl = false;
    boolean sawUpdateAndInspect = false;
    boolean sawInterfaceRead = false;
    boolean sawThrow = false;

    var dc = new DecompInterface();
    try {
      if (!dc.openProgram(currentProgram)) throw new AssertionError(dc.getLastMessage());
      for (var f : functions) {
        var res = dc.decompileFunction(f, 30, monitor);
        if (!res.decompileCompleted()) {
          println("CORPUS_FAIL " + f.getName(true) + " : " + res.getErrorMessage());
          continue;
        }
        String full = f.getName(true);
        String c = res.getDecompiledFunction().getC();
        int extra = count(EXTRAOUT, c);
        int concat = count(CONCAT, c);
        int fields = count(FIELD, c);
        int rawPp = count(RAW_PP, c);
        int rawThr = count(RAW_THR, c);
        int emptyRetAsync = count(EMPTY_RET_ASYNC, c);
        int clib = count(CLIB_POLLUTION, c);
        int objUses = DartValueAnalyzer.objectUses(currentProgram, f).size();
        totalExtraout += extra;
        totalConcat += concat;
        totalFields += fields;
        totalRawPp += rawPp;
        totalRawThr += rawThr;
        totalEmptyRetAsync += emptyRetAsync;
        totalClib += clib;
        analyzed++;
        println(String.format(
            "CORPUS_FN %-55s params=%d fields=%d objUses=%d extraout=%d concat=%d rawPP=%d rawTHR=%d",
            full, f.getParameterCount(), fields, objUses, extra, concat, rawPp, rawThr));
        if (getScriptArgs().length > 0 && "dump".equals(getScriptArgs()[0])) {
          println(c);
          println("------------------------------------------------------------");
        }
        if (full.endsWith("::syncTryCatchRethrow")) {
          // A zero-argument throw also has zero extraouts, but loses the exception.
          sawThrow = true;
          require(c.contains("Stub_Throw(new_ArgumentError)") || c.contains("throw_stub(new_ArgumentError)"),
              "Expected the allocated ArgumentError as the exception: " + c);
        } else if (full.endsWith("AuthClient::buildUrl")) {
          sawBuildUrl = true;
          require(fields >= 3, "Expected multi-hop typed fields in AuthClient::buildUrl, got " + fields);
        } else if (full.endsWith("Session::updateAndInspect")) {
          sawUpdateAndInspect = true;
          require(fields >= 4, "Expected multi-hop typed fields in Session::updateAndInspect, got " + fields);
        } else if (full.endsWith("::readInterfaceName")) {
          sawInterfaceRead = true;
          require(fields == 0 && objUses == 0,
              "Soundness violation: implemented UserBase propagated fields=" + fields + " objUses=" + objUses);
        }
      }
    } finally {
      dc.dispose();
    }
    long stackLimit = DartThreadAnalyzer.provedThreadOffset(currentProgram, "stack_limit");
    long writeBarrierMask = DartThreadAnalyzer.provedThreadOffset(currentProgram, "write_barrier_mask");
    long heapBase = DartThreadAnalyzer.provedThreadOffset(currentProgram, "heap_base");
    long dispatchTable = DartThreadAnalyzer.provedThreadOffset(currentProgram, "dispatch_table");
    long nullObject = DartThreadAnalyzer.provedThreadOffset(currentProgram, "null_object");
    long sentinel = DartThreadAnalyzer.provedThreadOffset(currentProgram, "sentinel");
    long fieldTable = DartThreadAnalyzer.provedThreadOffset(currentProgram, "field_table_values");
    long sharedFieldTable = DartThreadAnalyzer.provedThreadOffset(currentProgram, "shared_field_table_values");
    println(String.format(
        "CORPUS_THR_ROLES stack_limit=%d write_barrier_mask=%d heap_base=%d dispatch_table=%d null_object=%d sentinel=%d field_table_values=%d shared_field_table_values=%d",
        stackLimit, writeBarrierMask, heapBase, dispatchTable, nullObject, sentinel, fieldTable, sharedFieldTable));
    println(String.format(
        "CORPUS_SUMMARY arch=%s fns=%d/%d fields=%d extraout=%d concat=%d rawPP=%d rawTHR=%d",
        currentProgram.getLanguageID(), analyzed, functions.size(),
        totalFields, totalExtraout, totalConcat, totalRawPp, totalRawThr));

    require(analyzed == functions.size(), "Decompile failures: " + analyzed + "/" + functions.size());
    require(totalExtraout == 0, "Expected zero extraout artifacts, got " + totalExtraout);
    require(totalClib == 0, "Expected zero C library signature pollution, got " + totalClib);
    require(totalEmptyRetAsync == 0, "Expected zero empty Stub_ReturnAsync*(), got " + totalEmptyRetAsync);
    require(sawBuildUrl && sawUpdateAndInspect && sawInterfaceRead && sawThrow,
        "Missing expected corpus fixture functions");
    require(totalFields >= 24, "Expected at least 24 typed field accesses, got " + totalFields);
    require(stackLimit >= 0, "Expected structural THR stack_limit role");
    if (DartTarget.of(currentProgram) == DartTarget.X64) {
      require(totalConcat == 0, "Expected zero CONCAT artifacts on x64, got " + totalConcat);
      require(writeBarrierMask >= 0 && dispatchTable >= 0 && nullObject >= 0,
          "Expected structural x64 THR roles (write_barrier_mask, dispatch_table, null_object)");
    }
    println("CORPUS_PASS");
  }

  private static int count(Pattern p, String text) {
    var m = p.matcher(text);
    int n = 0;
    while (m.find()) n++;
    return n;
  }
}
