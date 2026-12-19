package ghidart.analysis;

import ghidra.app.util.PseudoDisassembler;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.lang.InsufficientBytesException;
import ghidra.program.model.lang.UnknownContextException;
import ghidra.program.model.lang.UnknownInstructionException;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import java.nio.ByteBuffer;

/** x64 entry evidence available before Ghidra owns any instructions. */
public final class DartX64Entries implements DartFunctionAnalyzer.Entries {
  private final Program program;
  private final AddressSetView region;
  private final TaskMonitor monitor;

  DartX64Entries(Program program, AddressSetView region, TaskMonitor monitor) {
    this.program = program;
    this.region = region;
    this.monitor = monitor;
  }

  @Override
  public boolean isFrame(Address entry) {
    var push = program.getListing().getInstructionAt(entry);
    if (push == null || !push.getMnemonicString().equals("PUSH")
        || !program.getRegister("RBP").equals(push.getRegister(0))) return false;
    var move = push.getNext();
    return move != null && move.getAddress().equals(push.getFallThrough())
        && move.getMnemonicString().equals("MOV")
        && program.getRegister("RBP").equals(move.getRegister(0))
        && program.getRegister("RSP").equals(move.getRegister(1));
  }

  // PUSH RBP; MOV RBP,RSP (either MOV direction). A byte hit is only
  // a candidate: CFG recovery still has to establish ownership.
  @Override
  public AddressSet scan() throws CancelledException {
    var frames = new AddressSet();
    byte[] bytes = new byte[65536 + 3];
    for (var range : region) {
      for (long offset = 0; offset + 4 <= range.getLength(); offset += 65536) {
        monitor.checkCancelled();
        int count = (int) Math.min(bytes.length, range.getLength() - offset);
        var start = range.getMinAddress().add(offset);
        try {
          count = program.getMemory().getBytes(start, bytes, 0, count);
        } catch (MemoryAccessException e) {
          break;
        }
        for (int i = 0; i + 4 <= count; i++) {
          if (bytes[i] != 0x55 || bytes[i + 1] != 0x48) continue;
          if (bytes[i + 2] == (byte) 0x89 && bytes[i + 3] == (byte) 0xe5
              || bytes[i + 2] == (byte) 0x8b && bytes[i + 3] == (byte) 0xec)
            frames.add(start.add(i));
        }
      }
    }
    return frames;
  }

  /** Only used when the instruction table survived but Code.payloadInfo did not. */
  public static int normalEntryOffset(Program program, Address image, ByteBuffer bytes,
      int pc, int size, int checked, int normal) {
    if (size <= normal) return 0;
    // BranchOnMonomorphicCheckedEntryJIT reserves a trap-filled prefix.
    // Only the AOT entry matters here, not the full JIT prefix size.
    if (bytes.get(pc) == (byte) 0xcc && bytes.get(pc + checked) == (byte) 0xe9) {
      long destination = checked + 5L + bytes.getInt(pc + checked + 1);
      if (destination <= normal || destination >= size) return 0;
      for (int i = 0; i < normal; i++) {
        if ((i < checked || i >= checked + 5) && bytes.get(pc + i) != (byte) 0xcc) return 0;
      }
      return normal;
    }

    // MonomorphicCheckedEntryAOT begins with JMP [THR+slot]; NOP.
    // The CID load and untag width vary. Decode through the comparison
    // and require the mismatch edge to return to this exact trampoline.
    if (bytes.get(pc) != 0x41 || bytes.get(pc + 1) != (byte) 0xff
        || bytes.get(pc + checked - 1) != (byte) 0x90) return 0;
    var decoder = new PseudoDisassembler(program);
    var start = image.add(pc);
    try {
      var miss = decoder.disassemble(start);
      if (!"JMP".equals(miss.getMnemonicString()) || miss.getLength() != checked - 1
          || DartX64Helpers.threadOffset(miss, 0) < 0) return 0;
      int offset = checked;
      for (String name : new String[] {"SAR", "MOV", "CMP", "JNZ"}) {
        if (offset >= normal) return 0;
        var ins = decoder.disassemble(start.add(offset));
        String mnemonic = ins.getMnemonicString();
        offset += ins.getLength();
        if (name.equals("MOV") && mnemonic.equals("MOVZX")) continue;
        if (!name.equals(mnemonic)) return 0;
        if (name.equals("MOV")) {
          if (offset >= normal) return 0;
          var shift = decoder.disassemble(start.add(offset));
          if (!"SHR".equals(shift.getMnemonicString())) return 0;
          offset += shift.getLength();
        }
        if (name.equals("JNZ") && !start.equals(ins.getAddress(0))) return 0;
      }
      if (offset == normal || offset == normal - 1 && bytes.get(pc + offset) == (byte) 0x90)
        return normal;
    } catch (InsufficientBytesException | UnknownContextException | UnknownInstructionException e) {
      // Missing or undecodable prefix. Keep the table's payload start.
    }
    return 0;
  }
}
