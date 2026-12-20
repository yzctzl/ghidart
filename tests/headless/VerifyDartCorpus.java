import ghidart.analysis.DartValueAnalyzer;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.script.GhidraScript;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Function;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.regex.Pattern;

/** Analyze and audit all fixture functions in tests/fixtures/corpus.dart. */
public class VerifyDartCorpus extends GhidraScript {
  private static final Pattern EXTRAOUT = Pattern.compile("\\bextraout_[A-Za-z0-9_]+");
  private static final Pattern CONCAT = Pattern.compile("\\bCONCAT\\d+\\(");
  private static final Pattern FIELD = Pattern.compile("->[A-Za-z0-9_]+");
  private static final Pattern RAW_PP = Pattern.compile("\\(PP\\s*\\+");
  private static final Pattern RAW_THR = Pattern.compile("\\(THR\\s*\\+");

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
    if (functions.isEmpty()) {
      throw new AssertionError("No corpus.dart functions found in program");
    }
    var selected = new AddressSet();
    for (var f : functions) selected.add(f.getEntryPoint());
    var log = new MessageLog();
    if (!new DartValueAnalyzer().analyzeFunctions(currentProgram, selected, monitor, log)) {
      throw new AssertionError("DartValueAnalyzer failed: " + log);
    }

    int totalExtraout = 0;
    int totalConcat = 0;
    int totalFields = 0;
    int totalRawPp = 0;
    int totalRawThr = 0;
    int analyzed = 0;

    var dc = new DecompInterface();
    try {
      if (!dc.openProgram(currentProgram)) throw new AssertionError(dc.getLastMessage());
      for (var f : functions) {
        var res = dc.decompileFunction(f, 30, monitor);
        if (!res.decompileCompleted()) {
          println("CORPUS_FAIL " + f.getName(true) + " : " + res.getErrorMessage());
          continue;
        }
        String c = res.getDecompiledFunction().getC();
        int extra = count(EXTRAOUT, c);
        int concat = count(CONCAT, c);
        int fields = count(FIELD, c);
        int rawPp = count(RAW_PP, c);
        int rawThr = count(RAW_THR, c);
        int objUses = DartValueAnalyzer.objectUses(currentProgram, f).size();
        totalExtraout += extra;
        totalConcat += concat;
        totalFields += fields;
        totalRawPp += rawPp;
        totalRawThr += rawThr;
        analyzed++;
        println(String.format(
            "CORPUS_FN %-55s params=%d fields=%d objUses=%d extraout=%d concat=%d rawPP=%d rawTHR=%d",
            f.getName(true), f.getParameterCount(), fields, objUses, extra, concat, rawPp, rawThr));
        if (getScriptArgs().length > 0 && "dump".equals(getScriptArgs()[0])) {
          println(c);
          println("------------------------------------------------------------");
        }
      }
    } finally {
      dc.dispose();
    }
    println(String.format(
        "CORPUS_THR_ROLES stack_limit=%d write_barrier_mask=%d heap_base=%d dispatch_table=%d null_object=%d",
        ghidart.listing.DartSlotViews.provedThreadOffset(currentProgram, "stack_limit"),
        ghidart.listing.DartSlotViews.provedThreadOffset(currentProgram, "write_barrier_mask"),
        ghidart.listing.DartSlotViews.provedThreadOffset(currentProgram, "heap_base"),
        ghidart.listing.DartSlotViews.provedThreadOffset(currentProgram, "dispatch_table"),
        ghidart.listing.DartSlotViews.provedThreadOffset(currentProgram, "null_object")));
    println(String.format(
        "CORPUS_SUMMARY arch=%s fns=%d/%d fields=%d extraout=%d concat=%d rawPP=%d rawTHR=%d",
        currentProgram.getLanguageID(), analyzed, functions.size(),
        totalFields, totalExtraout, totalConcat, totalRawPp, totalRawThr));
  }

  private static int count(Pattern p, String text) {
    var m = p.matcher(text);
    int n = 0;
    while (m.find()) n++;
    return n;
  }
}
