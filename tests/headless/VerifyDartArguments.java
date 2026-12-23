import ghidart.analysis.DartValueAnalyzer;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.script.GhidraScript;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Function;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.PcodeOp;
import java.util.HashMap;
import java.util.Set;

/** Compare actual call inputs with fixtures/arguments.dart, including repeat analysis. */
public class VerifyDartArguments extends GhidraScript {
  @Override
  protected void run() throws Exception {
    var selected = new AddressSet();
    var functions = new HashMap<String, Function>();
    var names = Set.of("abiProbe", "abiNamed", "abiMix", "abiWide", "abiGen",
        "forward", "usesResult", "viaClosure", "discard");
    for (var f : currentProgram.getFunctionManager().getFunctions(true)) {
      if (!names.contains(f.getName())) continue;
      selected.add(f.getEntryPoint());
      functions.put(f.getName(), f);
    }
    if (!names.equals(functions.keySet())) throw new AssertionError(functions.keySet());
    var caller = functions.get("abiProbe");
    for (int pass = 1; pass <= 3; pass++) {
      var log = new MessageLog();
      if (!new DartValueAnalyzer().analyzeFunctions(currentProgram, selected, monitor, log))
        throw new AssertionError(log.toString());
      var calls = DartValueAnalyzer.callInputs(currentProgram, caller);
      var units = calls.stream().filter(c -> "unit".equals(c.argumentName())).toList();
      if (units.size() != 2 || !units.get(0).expression().equals(units.get(1).expression())
          || units.stream().anyMatch(c -> !c.expression().equals("arg[2]:8"))
          || calls.stream().filter(c -> "descriptor".equals(c.argumentName())).count() != 4
          || calls.stream().noneMatch(c -> "typeArguments".equals(c.argumentName())
              && c.expression().contains("String"))) throw new AssertionError("Descriptor inputs " + units);
      var mixed = calls.stream().filter(c -> c.site().equals(units.get(1).site())
          && c.input() >= 0).toList();
      if (mixed.size() != 6 || !mixed.get(0).expression().equals("arg[0]:8")
          || !mixed.get(1).expression().equals("arg[0]:8")
          || !mixed.get(3).expression().contains("INT_ADD8(arg[3]:8, 0x1)"))
        throw new AssertionError("Mixed inputs " + mixed);
      var receivers = calls.stream().filter(c -> c.input() == -1).flatMap(c -> c.sources().stream())
          .filter(s -> s.kind().equals("dispatch receiver")).toList();
      if (receivers.size() != 1 || !receivers.get(0).detail().equals("arg[1]:8"))
        throw new AssertionError("Dispatch receiver " + receivers);
      var dc = new DecompInterface();
      try {
        dc.openProgram(currentProgram);
        for (var name : Set.of("forward", "usesResult")) {
          var forward = functions.get(name);
          var generic = dc.decompileFunction(forward, 30, monitor);
          if (!generic.decompileCompleted()) throw new AssertionError(generic.getErrorMessage());
          var body = generic.getDecompiledFunction().getC();
          var thr = currentProgram.getRegister("THR");
          var source = thr.equals(currentProgram.getRegister("x26")) ? "x26" : "R14";
          if (!body.contains("->type_args_len_smi") || !body.contains("->stack_words_smi")
              || !body.contains("DartThread_in_" + source + " THR;") || !body.contains("THR->stack_limit"))
            throw new AssertionError("Missing ABI inputs: " + body);
          var inputs = DartValueAnalyzer.callInputs(currentProgram, forward).stream()
              .filter(c -> c.argumentName() != null).toList();
          if (!inputs.stream().map(DartValueAnalyzer.CallInput::argumentName).toList().equals(
              java.util.List.of("descriptor", "arg2", "arg1", "receiver", "typeArguments"))
              || inputs.stream().map(DartValueAnalyzer.CallInput::site).distinct().count() != 1
              || body.contains("extraout_") || body.contains("return;")
              || name.equals("forward") && !returnsIndirect(generic.getHighFunction(), 5))
            throw new AssertionError("Lost generic dispatch: " + inputs + body);
        }
        for (var name : Set.of("viaClosure", "discard")) {
          var f = functions.get(name);
          var inputs = DartValueAnalyzer.callInputs(currentProgram, f).stream()
              .map(DartValueAnalyzer.CallInput::argumentName).filter(java.util.Objects::nonNull).toList();
          var closure = dc.decompileFunction(f, 30, monitor);
          if (!closure.decompileCompleted()) throw new AssertionError(closure.getErrorMessage());
          var code = closure.getDecompiledFunction().getC();
          if (!inputs.equals(java.util.List.of("descriptor", "arg1", "closure"))
              || code.contains("extraout_")
              || returnsIndirect(closure.getHighFunction(), 3) != name.equals("viaClosure"))
            throw new AssertionError("Closure flow: " + inputs + code);
        }
        var result = dc.decompileFunction(caller, 30, monitor);
        if (!result.decompileCompleted()) throw new AssertionError(result.getErrorMessage());
        var code = result.getDecompiledFunction().getC();
        var arities = code.lines().filter(line -> line.contains(" = abiMix("))
            .map(line -> line.split(",").length).toList();
        if (!arities.equals(java.util.List.of(6, 5))) throw new AssertionError(code);
      } finally {
        dc.dispose();
      }
    }
    println("ARGUMENTS_PASS " + caller.getEntryPoint());
  }

  // A non-void prototype alone does not prove that the right value survived.
  private boolean returnsIndirect(HighFunction high, int arity) {
    for (var it = high.getPcodeOps(); it.hasNext();) {
      var ret = it.next();
      if (ret.getOpcode() != PcodeOp.RETURN || ret.getNumInputs() != 2) continue;
      var op = ret.getInput(1).getDef();
      while (op != null && (op.getOpcode() == PcodeOp.COPY || op.getOpcode() == PcodeOp.CAST))
        op = op.getInput(0).getDef();
      if (op != null && op.getOpcode() == PcodeOp.CALLIND && op.getNumInputs() == arity + 1)
        return true;
    }
    return false;
  }
}
