import ghidart.analysis.DartStartupAnalyzer;
import ghidart.snapshot.DartSnapshotAnalyzer;
import ghidra.app.script.GhidraScript;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import java.util.List;

/** Compare a damaged copy in ProgramDB with the intact snapshot's Code entries. */
public class VerifyTableRecovery extends GhidraScript {
  @Override
  protected void run() throws Exception {
    var program = currentProgram;
    var read = DartSnapshotAnalyzer.class.getDeclaredMethod("read",
        ghidra.program.model.listing.Program.class, ghidra.util.task.TaskMonitor.class);
    read.setAccessible(true);
    @SuppressWarnings("unchecked")
    var images = (List<DartSnapshotAnalyzer.Snapshot>) read.invoke(null, program, monitor);
    var target = images.getLast();
    var header = target.objects().header;
    String stage = getScriptArgs()[0];
    int offset = switch (stage) {
      case "Alloc", "Invalid" -> header.firstClusterOffset;
      case "Fill" -> target.objects().fillStartOffset;
      case "Roots" -> target.objects().fillEndOffset;
      default -> throw new AssertionError(stage);
    };
    // A run of unterminated VLE bytes cannot represent a valid tag or root.
    program.getMemory().setBytes(target.data().add(offset), new byte[16]);
    if (stage.equals("Invalid")) {
      long image = ghidart.snapshot.DartInstructionsTable.roundUp(header.totalSize,
          header.profile.topLevelCid16 ? 16 : 64);
      // The second PC must be strictly after the first one.
      var first = target.data().add(image + header.instructionTableDataOffset + 32);
      program.getMemory().setInt(first.add(8), program.getMemory().getInt(first));
    }
    var log = new MessageLog();
    if (!DartStartupAnalyzer.analyzeProgram(program, monitor, log)) throw new AssertionError(log);
    var options = program.getOptions("ghidart.L2");
    if (stage.equals("Invalid")) {
      if (options.getInt("L2.tableRanges", 0) != 0
          || !DartStartupAnalyzer.sources(program).contains("L1"))
        throw new AssertionError("invalid instruction table was used or L1 did not run: " + log);
      println("TABLE_PASS Invalid");
      return;
    }
    if (!"PARTIAL".equals(options.getString("L2.status", ""))
        || !options.getString("L2.recovery.error", "").contains(stage)
        || options.getInt("L2.tableRanges", -1) != target.units().size()
        || program.getMemory().getBlock("DartObjects_isolate") != null
        || (images.size() == 2) != (program.getMemory().getBlock("DartObjects_vm") != null)
        || DartStartupAnalyzer.sources(program).contains("L1")) throw new AssertionError(log);
    var base = program.getImageBase();
    int alternate = 0;
    for (var unit : target.units()) {
      monitor.checkCancelled();
      Address entry = base.add(unit.primaryEntry());
      var function = program.getFunctionManager().getFunctionAt(entry);
      if (function == null || function.getBody().getMinAddress().compareTo(base.add(unit.start())) < 0
          || function.getBody().getMaxAddress().compareTo(base.add(unit.end())) >= 0)
        throw new AssertionError("missing or overlapping owner at " + entry);
      if (unit.primaryEntry() != unit.start()) alternate++;
    }
    println("TABLE_PASS " + stage + " ranges=" + target.units().size() + " alternate=" + alternate);
  }
}
