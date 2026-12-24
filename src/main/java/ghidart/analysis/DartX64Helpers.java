package ghidart.analysis;

import ghidart.target.DartTarget;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.UnsignedLongLongDataType;
import ghidra.program.model.data.VoidDataType;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.scalar.Scalar;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** x64 SDK call contracts from Code identities or machine-only slow paths. */
public final class DartX64Helpers implements DartThreadCalls.Helpers {
  private static final Set<String> BARRIER_REGS = Set.of(
      "RBX", "RCX", "RDX", "RSI", "RDI", "R8", "R9", "R10", "R12", "R13");

  private final Program program;
  private final Map<Address, DartThreadCalls.Contract> targets = new HashMap<>();

  DartX64Helpers(Program program, Map<Address, DartStubContracts.Role> roles) {
    this.program = program;
    for (var entry : roles.entrySet()) {
      var target = entry.getKey();
      var role = entry.getValue();
      if (role == DartStubContracts.Role.STATIC_INIT
          && !pushesField(program.getFunctionManager().getFunctionAt(target))) continue;
      targets.put(target, DartStubContracts.contract(program, target, role));
    }
  }

  private record Helper(String name, List<String> parameters, DataType returnType,
      boolean noReturn) implements DartThreadCalls.Contract {
    public String prototype(Program program) { return null; }
  }

  private static final DartThreadCalls.Contract STACK_CHECK =
      DartStubContracts.fixed(DartTarget.X64, DartStubContracts.Role.GUARD_FPU);

  public record FrameEffect(long slot, boolean init, boolean typed) {
    DartThreadCalls.Contract contract() {
      if (typed) {
        return new Helper("__dart_call_suspend_typed",
            List.of("argument", "type_args"), UnsignedLongLongDataType.dataType, false);
      }
      return new Helper(init ? "__dart_call_init" : "__dart_call_suspend_value",
          List.of(init ? "type_args" : "argument"), UnsignedLongLongDataType.dataType, false);
    }
  }

  @Override
  public boolean isSharedTail(Function tail) {
    return suspendReturn(program, tail) != null;
  }

  /** x64 ReturnStub takes completion_value in RAX, which is outside __dart's
   * positional inputs. Binding __dart_call_suspend_value lets tail-jumped
   * Stub_ReturnAsync* sites recover their completion_value argument cleanly.
   */
  @Override
  public void prepareSharedTail(Function tail) {
    if (tail == null || !DartAbiAnalyzer.automatic(tail)) return;
    try {
      if (!"__dart_call_suspend_value".equals(tail.getCallingConventionName())
          || tail.getParameterCount() != 1) {
        var word = UnsignedLongLongDataType.dataType;
        var param = new ghidra.program.model.listing.ParameterImpl(
            "completion_value", word, program);
        var ret = new ghidra.program.model.listing.ReturnParameterImpl(word, program);
        tail.updateFunction("__dart_call_suspend_value", ret,
            Function.FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS, true,
            ghidra.program.model.symbol.SourceType.ANALYSIS, param);
      }
    } catch (ghidra.util.exception.InvalidInputException
        | ghidra.util.exception.DuplicateNameException e) {
      // Leave default signature intact if the calling convention is unavailable.
    }
  }

  @Override
  public DartThreadCalls.Contract recognize(Function caller, Instruction call) {
    if (!is(call, "CALL")) return null;
    Address directTarget = call.getFlowType().isComputed()
        ? overrideCallTarget(call) : directCallTarget(call);
    if (directTarget != null) {
      if (!targets.containsKey(directTarget)) {
        var callee = program.getFunctionManager().getFunctionAt(directTarget);
        var effect = callee == null ? null : frameEffect(program, callee);
        DartThreadCalls.updateFrameFixup(program, callee, effect == null ? null : effect.slot());
        var contract = effect != null ? effect.contract()
            : (callee != null && suspendReturn(program, callee) != null
                ? new Helper("__dart_call_suspend_value",
                    List.of("completion_value"), UnsignedLongLongDataType.dataType, false)
                : null);
        targets.put(directTarget, contract);
      }
      var direct = targets.get(directTarget);
      if (direct != null) {
        if ("__dart_call_suspend_value".equals(direct.name())
            || "__dart_call_suspend_typed".equals(direct.name())) {
          Address resume = suspendResumeTarget(program, call.getAddress());
          if (resume != null && !call.isFallThroughOverridden()) {
            call.setFallThrough(resume);
          }
        }
        return direct;
      }
    }
    var barrier = barrierAt(caller, call);
    if (barrier != null) return barrier;
    if (call.getFlowType().isComputed() && threadOffset(call, 0) >= 0) {
      var owner = program.getFunctionManager().getFunctionContaining(call.getAddress());
      var tail = owner == null ? null : suspendReturn(program, owner);
      if (tail != null) return tail;
      var guard = stackCheckAt(caller, call);
      if (guard != null) return guard;
    }
    if (call.getFlowType().isComputed()) {
      if (DartPoolReferences.isInlineTypeTestCall(program, caller, call)) {
        return DartStubContracts.inlineTypeTest();
      }
      return DartLeafCalls.recognize(program, caller, call);
    }
    return null;
  }

  private record StackOverflowSlow(Instruction entry, Instruction call, Address resume) {}

  /** Match a Dart x64 CheckStackOverflowSlowPath starting at {@code entry}:
   * either framed {@code CALL stub; JMP resume} or frameless
   * {@code PUSH RBP; MOV RBP, RSP; CALL stub; [MOV RSP, RBP;] POP RBP; JMP resume}.
   */
  private static StackOverflowSlow matchStackOverflowSlow(Instruction entry, Function optionalCaller) {
    if (entry == null) return null;
    if (optionalCaller != null && !optionalCaller.getBody().contains(entry.getAddress())) return null;
    var program = entry.getProgram();
    var rbp = program.getRegister("RBP");
    var rsp = program.getRegister("RSP");
    boolean frameless = false;
    Instruction cur = entry;
    if (is(cur, "PUSH") && rbp.equals(cur.getRegister(0))) {
      var mov = cur.getNext();
      if (!is(mov, "MOV") || !mov.getAddress().equals(cur.getFallThrough())
          || !rbp.equals(mov.getRegister(0)) || !rsp.equals(mov.getRegister(1))) return null;
      cur = mov.getNext();
      if (cur == null || !cur.getAddress().equals(mov.getFallThrough())) return null;
      frameless = true;
    }
    if (!is(cur, "CALL") || (cur.getFlowType().isComputed() && threadOffset(cur, 0) < 0)) return null;
    var call = cur;
    var after = call.getNext();
    if (after == null || !after.getAddress().equals(call.getFallThrough())) return null;
    if (frameless) {
      if (is(after, "MOV") && rsp.equals(after.getRegister(0)) && rbp.equals(after.getRegister(1))) {
        var next = after.getNext();
        if (next == null || !next.getAddress().equals(after.getFallThrough())) return null;
        after = next;
      }
      if (!is(after, "POP") || !rbp.equals(after.getRegister(0))) return null;
      var next = after.getNext();
      if (next == null || !next.getAddress().equals(after.getFallThrough())) return null;
      after = next;
    }
    if (!is(after, "JMP") || after.getFlows().length != 1) return null;
    Address resume = after.getFlows()[0];
    if (optionalCaller != null
        && (!optionalCaller.getBody().contains(call.getAddress())
            || !optionalCaller.getBody().contains(after.getAddress())
            || !optionalCaller.getBody().contains(resume))) return null;
    return new StackOverflowSlow(entry, call, resume);
  }

  private static StackOverflowSlow slowFromCall(Instruction call, Function optionalCaller) {
    if (call == null) return null;
    var entry = call;
    if (call.getFallFrom() != null) {
      var mov = call.getPrevious();
      var push = mov == null ? null : mov.getPrevious();
      var program = call.getProgram();
      var rbp = program.getRegister("RBP");
      var rsp = program.getRegister("RSP");
      if (push != null && is(push, "PUSH") && rbp.equals(push.getRegister(0))
          && is(mov, "MOV") && mov.getAddress().equals(push.getFallThrough())
          && call.getAddress().equals(mov.getFallThrough())
          && rbp.equals(mov.getRegister(0)) && rsp.equals(mov.getRegister(1))) {
        entry = push;
      }
    }
    var slow = matchStackOverflowSlow(entry, optionalCaller);
    return slow != null && slow.call().getAddress().equals(call.getAddress()) ? slow : null;
  }

  /** True iff {@code cmpAddr} is a proved x64 {@code CMP RSP, [THR + off]; JBE slow}
   * stack-overflow check whose slow path calls a stack-overflow stub and rejoins {@code JBE}'s fallthrough.
   */
  public static boolean isProvedStackLimitCompare(Program program, Address cmpAddr) {
    if (program == null || cmpAddr == null) return false;
    var cmp = program.getListing().getInstructionAt(cmpAddr);
    if (!is(cmp, "CMP") || !program.getRegister("RSP").equals(cmp.getRegister(0))
        || threadOffset(cmp, 1) < 0) return false;
    var branch = cmp.getNext();
    if (!is(branch, "JBE") || !branch.getAddress().equals(cmp.getFallThrough())
        || branch.getFlows().length != 1 || branch.getFallThrough() == null) return false;
    var slow = matchStackOverflowSlow(
        program.getListing().getInstructionAt(branch.getFlows()[0]), null);
    return slow != null && branch.getFallThrough().equals(slow.resume());
  }

  // CheckStackOverflowInstr branches to a slow path that preserves live
  // inputs and rejoins the exact fallthrough of the original guard.
  private static DartThreadCalls.Contract stackCheckAt(Function caller, Instruction call) {
    var slow = slowFromCall(call, caller);
    if (slow == null) return null;
    var refs = call.getProgram().getReferenceManager().getReferencesTo(slow.entry().getAddress());
    if (!refs.hasNext() || slow.entry().getFallFrom() != null) return null;
    var listing = caller.getProgram().getListing();
    var branch = listing.getInstructionAt(refs.next().getFromAddress());
    if (refs.hasNext() || !is(branch, "JBE") || !caller.getBody().contains(branch.getAddress())
        || !slow.resume().equals(branch.getFallThrough())) return null;
    var cmp = branch.getPrevious();
    if (!is(cmp, "CMP") || !branch.getAddress().equals(cmp.getFallThrough())
        || !caller.getBody().contains(cmp.getAddress()) || threadOffset(cmp, 1) < 0
        || !caller.getProgram().getRegister("RSP").equals(cmp.getRegister(0))) return null;
    return STACK_CHECK;
  }

  /** Recognize Assembler::StoreBarrier / ArrayStoreBarrier's overlap mask:
   * MOV R11B,[obj-1]; SHR R11D,2; AND R11D,[THR+mask]; TEST [val-1],R11B; JZ done.
   * Dart's write_barrier_mask only tests bits 0..1 (<= 0x3f), so stale upper
   * bytes of R11 never participate in the test.
   */
  public static boolean isBarrierMask(Program program, Address address) {
    var ins = program.getListing().getInstructionAt(address);
    return barrierCheck(ins) != null;
  }

  private record BarrierCheck(Register object, Register value, Instruction mov, Instruction jz) {}

  private static BarrierCheck barrierCheck(Instruction and) {
    if (!is(and, "AND") || threadOffset(and, 1) < 0) return null;
    var program = and.getProgram();
    var r11d = program.getRegister("R11D");
    var r11b = program.getRegister("R11B");
    if (!r11d.equals(and.getRegister(0))) return null;
    var shr = and.getPrevious();
    if (!is(shr, "SHR") || !and.getAddress().equals(shr.getFallThrough())
        || !r11d.equals(shr.getRegister(0)) || scalar(shr, 1) != 2) return null;
    var mov = shr.getPrevious();
    if (!is(mov, "MOV") || !shr.getAddress().equals(mov.getFallThrough())
        || !r11b.equals(mov.getRegister(0))) return null;
    var object = tagBase(mov, 1);
    if (object == null) return null;
    var test = and.getNext();
    if (!is(test, "TEST") || !test.getAddress().equals(and.getFallThrough())
        || !r11b.equals(test.getRegister(1))) return null;
    var value = tagBase(test, 0);
    if (value == null) return null;
    var jz = test.getNext();
    if (!is(jz, "JZ") || !jz.getAddress().equals(test.getFallThrough())
        || jz.getFlows().length != 1) return null;
    return new BarrierCheck(object, value, mov, jz);
  }

  private record BarrierCall(BarrierCheck check, Register object, Address after,
      int pushes, Register movedObject) {}

  /** Match a StoreBarrier or ArrayStoreBarrier slow-path call (shared by ABI recovery and THR role proving). */
  private static BarrierCall matchBarrierCall(Function optionalCaller, Instruction call) {
    var program = call.getProgram();
    if (optionalCaller != null && !optionalCaller.getBody().contains(call.getAddress())) return null;
    var rax = program.getRegister("RAX");
    int pushes = 0;
    Register movedObject = null;
    var cursor = call.getPrevious();
    for (int i = 0; i < 4 && cursor != null
        && (optionalCaller == null || optionalCaller.getBody().contains(cursor.getAddress())); i++) {
      if (is(cursor, "JZ")) break;
      var next = cursor.getFallThrough();
      if (next == null || (i == 0 && !call.getAddress().equals(next))) return null;
      if (is(cursor, "PUSH") && cursor.getRegister(0) != null) {
        pushes++;
      } else if (is(cursor, "MOV") && cursor.getRegister(0) != null && cursor.getRegister(1) != null) {
        if (rax.equals(cursor.getRegister(1)) && !rax.equals(cursor.getRegister(0))) {
          movedObject = cursor.getRegister(0);
        } else if (!rax.equals(cursor.getRegister(0))) {
          return null;
        }
      } else {
        return null;
      }
      var prev = cursor.getPrevious();
      if (prev == null || !cursor.getAddress().equals(prev.getFallThrough())) return null;
      cursor = prev;
    }
    if (!is(cursor, "JZ") || cursor.getFlows().length != 1) return null;
    var test = cursor.getPrevious();
    if (test == null || !cursor.getAddress().equals(test.getFallThrough())) return null;
    var and = test.getPrevious();
    var check = and == null ? null : barrierCheck(and);
    if (check == null || !check.jz().getAddress().equals(cursor.getAddress())) return null;
    Address after = call.getFallThrough();
    for (int i = 0; i < pushes; i++) {
      if (after == null) return null;
      var pop = program.getListing().getInstructionAt(after);
      if (!is(pop, "POP")) return null;
      after = pop.getFallThrough();
    }
    if (after == null || !after.equals(cursor.getFlows()[0])) return null;
    Register object = rax.equals(check.object()) && movedObject != null ? movedObject : check.object();
    if (!BARRIER_REGS.contains(object.getName())) return null;
    return new BarrierCall(check, object, after, pushes, movedObject);
  }

  /** StoreBarrier and ArrayStoreBarrier in assembler_x64.cc.
   * Matches both PC-relative WriteBarrierWrappers calls and indirect THR calls.
   */
  private static DartThreadCalls.Contract barrierAt(Function caller, Instruction call) {
    if (call.getFlowType().isComputed() && threadOffset(call, 0) < 0) return null;
    var match = matchBarrierCall(caller, call);
    if (match == null) return null;
    if (caller.getProgram().getRegister("RDX").equals(match.object())
        && isArrayStoreBefore(caller, match.check().mov(), match.after())) {
      return DartStubContracts.fixed(DartTarget.X64, DartStubContracts.Role.ARRAY_BARRIER);
    }
    return new Helper(
        DartStubContracts.writeBarrierConvention(DartTarget.X64, match.object().getName()),
        DartStubContracts.writeBarrierParams(DartTarget.X64, match.object().getName()),
        VoidDataType.dataType, false);
  }

  private static boolean isArrayStoreBefore(Function caller, Instruction mov, Address done) {
    var program = mov.getProgram();
    var r13 = program.getRegister("R13");
    var cursor = skipOptionalSmiCheck(mov, done);
    if (!is(cursor, "MOV") || (caller != null && !caller.getBody().contains(cursor.getAddress()))) {
      return false;
    }
    var op0 = cursor.getOpObjects(0);
    return op0.length == 1 && r13.equals(op0[0]);
  }

  private static Instruction skipOptionalSmiCheck(Instruction mov, Address done) {
    var cursor = mov == null ? null : mov.getPrevious();
    if (is(cursor, "JZ") && cursor.getFlows().length == 1 && done.equals(cursor.getFlows()[0])) {
      var smiTest = cursor.getPrevious();
      if (is(smiTest, "TEST") && cursor.getAddress().equals(smiTest.getFallThrough())) {
        cursor = smiTest.getPrevious();
      }
    }
    return cursor;
  }

  static FrameEffect frameEffect(Program program, Function function) {
    return function == null ? null : frameEffect(program, function.getEntryPoint(), function.getBody());
  }

  /** Identify x64 InitSuspendableFunctionStub and SuspendStub structurally,
   * independently of THR offsets, object layouts, or symbol names.
   */
  public static FrameEffect frameEffect(Program program, Address entry, AddressSetView body) {
    if (entry == null || body == null || body.getNumAddresses() > 4096) return null;
    var listing = program.getListing();
    var first = listing.getInstructionAt(entry);
    if (first == null) return null;
    var rbp = program.getRegister("RBP");
    var rsp = program.getRegister("RSP");
    var rax = program.getRegister("RAX");
    var rbx = program.getRegister("RBX");
    var rcx = program.getRegister("RCX");
    var rdx = program.getRegister("RDX");
    var r10 = program.getRegister("R10");

    // InitSuspendableFunctionStub: 9-instruction straight-line helper.
    if (is(first, "PUSH") && rbp.equals(first.getRegister(0))) {
      var code = new ArrayList<Instruction>(10);
      for (var ins : listing.getInstructions(body, true)) {
        code.add(ins);
        if (code.size() > 10) break;
      }
      if (code.size() == 9
          && isMoveReg(code.get(1), rbp, rsp)
          && is(code.get(2), "MOV") && r10.equals(code.get(2).getRegister(0))
          && poolOffset(code.get(2), 1) >= 0
          && is(code.get(3), "PUSH") && rax.equals(code.get(3).getRegister(0))
          && is(code.get(4), "CALL") && threadOffset(code.get(4), 0) >= 0
          && isMoveReg(code.get(5), rsp, rbp)
          && is(code.get(6), "POP") && rbp.equals(code.get(6).getRegister(0))
          && is(code.get(7), "MOV") && rax.equals(code.get(7).getRegister(1))
          && is(code.get(8), "RET")) {
        Long slot = baseDisp(code.get(7), 0, rbp);
        if (slot != null && slot < 0 && slot % 8 == 0) {
          return new FrameEffect(slot, true, false);
        }
      }
      return null;
    }

    // SuspendStub: reads caller suspend state [RBP+slot] into RBX, computes
    // frame size into RCX, enters stub frame, updates parent [RDX+slot], returns.
    Long slot = is(first, "MOV") && rbx.equals(first.getRegister(0)) ? baseDisp(first, 1, rbp) : null;
    if (slot == null || slot >= 0 || slot % 8 != 0) return null;
    var code = new ArrayList<Instruction>();
    for (var ins : listing.getInstructions(body, true)) code.add(ins);
    if (code.size() < 12) return null;
    if (!is(code.get(1), "LEA") || !rcx.equals(code.get(1).getRegister(0))
        || baseDisp(code.get(1), 1, rbp) == null
        || !is(code.get(2), "SUB") || !rcx.equals(code.get(2).getRegister(0))
        || !rsp.equals(code.get(2).getRegister(1))
        || !is(code.get(3), "PUSH") || !rbp.equals(code.get(3).getRegister(0))
        || !isMoveReg(code.get(4), rbp, rsp)) return null;
    boolean typed = is(code.get(5), "PUSH") && rdx.equals(code.get(5).getRegister(0));
    boolean parentWrite = false;
    boolean leave = false;
    for (int i = 5; i + 1 < code.size(); i++) {
      var a = code.get(i);
      var b = code.get(i + 1);
      if (is(a, "MOV") && rdx.equals(a.getRegister(0)) && isIndirectReg(a, 1, rbp)
          && is(b, "MOV") && rbx.equals(b.getRegister(1))
          && slot.equals(baseDisp(b, 0, rdx)) && b.getAddress().equals(a.getFallThrough())) {
        parentWrite = true;
      }
      if (i + 2 < code.size() && isMoveReg(a, rsp, rbp)
          && is(b, "POP") && rbp.equals(b.getRegister(0))
          && is(code.get(i + 2), "RET")) {
        leave = true;
      }
    }
    return parentWrite && leave ? new FrameEffect(slot, false, typed) : null;
  }

  /** x64 SuspendStubABI::kResumePcDistance == 5 (MOV RSP,RBP; POP RBP; RET).
   * Return the decoded resume instruction inside the caller when present.
   */
  public static Address suspendResumeTarget(Program program, Address callSite) {
    var caller = program.getFunctionManager().getFunctionContaining(callSite);
    if (caller == null) return null;
    Address resume = suspendResumeAddress(program, callSite);
    return resume != null && caller.getBody().contains(resume)
        && program.getListing().getInstructionAt(resume) != null ? resume : null;
  }

  /** Return an undecoded x64 resume address within the given CodeUnit payload. */
  public static Address suspendResumeSeed(Program program, Address callSite, AddressSetView payload) {
    Address resume = suspendResumeAddress(program, callSite);
    return resume != null && payload.contains(resume)
        && program.getListing().getInstructionAt(resume) == null ? resume : null;
  }

  private static Address suspendResumeAddress(Program program, Address callSite) {
    var listing = program.getListing();
    var call = listing.getInstructionAt(callSite);
    if (!is(call, "CALL")) return null;
    Address fall = call.getDefaultFallThrough();
    if (fall == null) return null;
    var rbp = program.getRegister("RBP");
    var rsp = program.getRegister("RSP");
    var mov = listing.getInstructionAt(fall);
    if (!isMoveReg(mov, rsp, rbp) || mov.getFallThrough() == null) return null;
    var pop = listing.getInstructionAt(mov.getFallThrough());
    if (!is(pop, "POP") || !rbp.equals(pop.getRegister(0)) || pop.getFallThrough() == null) return null;
    var ret = listing.getInstructionAt(pop.getFallThrough());
    if (!is(ret, "RET")) return null;
    Address resume = ret.getAddress().add(1);
    return resume.equals(fall.add(5)) ? resume : null;
  }

  /** GenerateReturnStub on x64: read caller suspend state into RBX, leave caller
   * frame, enter stub frame, push [RBX, RAX] and call [THR+off].
   */
  private static DartThreadCalls.Contract suspendReturn(Program program, Function function) {
    if (function == null || function.getBody().getNumAddresses() > 64) return null;
    var body = new ArrayList<Instruction>(12);
    for (var ins : program.getListing().getInstructions(function.getBody(), true)) {
      body.add(ins);
      if (body.size() > 12) return null;
    }
    if (body.size() != 11) return null;
    var rbp = program.getRegister("RBP");
    var rsp = program.getRegister("RSP");
    var rax = program.getRegister("RAX");
    var rbx = program.getRegister("RBX");
    Long slot = is(body.get(0), "MOV") && rbx.equals(body.get(0).getRegister(0))
        ? baseDisp(body.get(0), 1, rbp) : null;
    if (slot == null || slot >= 0 || slot % 8 != 0) return null;
    if (!isMoveReg(body.get(1), rsp, rbp)
        || !is(body.get(2), "POP") || !rbp.equals(body.get(2).getRegister(0))
        || !is(body.get(3), "PUSH") || !rbp.equals(body.get(3).getRegister(0))
        || !isMoveReg(body.get(4), rbp, rsp)
        || !is(body.get(5), "PUSH") || !rbx.equals(body.get(5).getRegister(0))
        || !is(body.get(6), "PUSH") || !rax.equals(body.get(6).getRegister(0))
        || !is(body.get(7), "CALL") || threadOffset(body.get(7), 0) < 0
        || !isMoveReg(body.get(8), rsp, rbp)
        || !is(body.get(9), "POP") || !rbp.equals(body.get(9).getRegister(0))
        || !is(body.get(10), "RET")) return null;
    return new Helper("__dart_call_suspend_return",
        List.of("suspend_state", "completion_value"), UnsignedLongLongDataType.dataType, false);
  }

  // GenerateInit[Late]StaticFieldStub pushes the incoming Field. The
  // runtime variant first pushes a null result slot. Reject earlier ABIs
  // and register reuse unless we see the incoming RDX itself being saved.
  private static boolean pushesField(Function stub) {
    return stub != null && pushesFieldAt(stub.getProgram(), stub.getEntryPoint(), stub.getBody());
  }

  private static boolean pushesFieldAt(Program program, Address entry, AddressSetView body) {
    if (entry == null) return false;
    var field = program.getRegister("RDX");
    var ins = program.getListing().getInstructionAt(entry);
    for (int i = 0; i < 16 && ins != null && (body == null || body.contains(ins.getAddress())); i++) {
      if (is(ins, "PUSH") && field.equals(ins.getRegister(0))) return true;
      if (!ins.getFlowType().isFallthrough() || ins.getFallThrough() == null) return false;
      for (var output : ins.getResultObjects()) {
        if (output instanceof Register reg && field.equals(reg.getBaseRegister())) return false;
      }
      ins = program.getListing().getInstructionAt(ins.getFallThrough());
    }
    return false;
  }

  // EmitDispatchTableCall loads the biased table into a temporary, then
  // calls [temp + cid * wordSize + selector]. SSA must agree on the slot.
  static boolean dispatch(Instruction call, String origin, Varnode address, Set<Varnode> classIds) {
    return dispatchBase(call, origin) && indexedByClass(address, classIds, 0);
  }

  static boolean dispatchBase(Instruction call, String origin) {
    if (!is(call, "CALL")) return false;
    var load = call.getPrevious();
    if (!is(load, "MOV") || !call.getAddress().equals(load.getFallThrough())) return false;
    long offset = threadOffset(load, 1);
    if (offset < 0 || !("THR_TABLE:" + Long.toHexString(offset)).equals(origin)) return false;
    var operands = call.getOpObjects(0);
    return (operands.length == 3 || operands.length == 4)
        && operands[0].equals(load.getRegister(0)) && operands[1] instanceof Register
        && operands[2] instanceof Scalar scale && scale.getValue() == 8;
  }

  // Unlike ARM64's reserved GDT register, any Thread pointer could be the
  // base here. Follow the scaled SSA index back to a proved tag extraction.
  private static boolean indexedByClass(Varnode node, Set<Varnode> classIds, int depth) {
    if (depth >= 8 || node.getDef() == null) return false;
    var op = node.getDef();
    return switch (op.getOpcode()) {
      case PcodeOp.COPY, PcodeOp.CAST -> indexedByClass(op.getInput(0), classIds, depth + 1);
      case PcodeOp.INT_ADD, PcodeOp.PTRSUB ->
          indexedByClass(op.getInput(0), classIds, depth + 1)
              || indexedByClass(op.getInput(1), classIds, depth + 1);
      case PcodeOp.PTRADD -> scaledClass(op.getInput(1), op.getInput(2), classIds);
      case PcodeOp.INT_MULT -> scaledClass(op.getInput(0), op.getInput(1), classIds);
      default -> false;
    };
  }

  private static boolean scaledClass(Varnode index, Varnode scale, Set<Varnode> classIds) {
    if (!scale.isConstant() || scale.getOffset() != 8) return false;
    return classIds.contains(DartSsaValues.classIndex(index));
  }

  static long threadOffset(Instruction ins, int operand) {
    var parts = ins.getOpObjects(operand);
    if (parts.length != 2 || !ins.getProgram().getRegister("THR").equals(parts[0])
        || !(parts[1] instanceof Scalar offset)) return -1;
    long bytes = offset.getSignedValue();
    return bytes > 0 && bytes % 8 == 0 ? bytes : -1;
  }

  private static long poolOffset(Instruction ins, int operand) {
    var parts = ins.getOpObjects(operand);
    if (parts.length != 2 || !ins.getProgram().getRegister("PP").equals(parts[0])
        || !(parts[1] instanceof Scalar offset)) return -1;
    return offset.getSignedValue();
  }

  private static Register tagBase(Instruction ins, int operand) {
    var parts = ins.getOpObjects(operand);
    if (parts.length == 2 && parts[0] instanceof Register reg && reg.getMinimumByteSize() == 8
        && parts[1] instanceof Scalar offset && offset.getSignedValue() == -1) {
      return reg;
    }
    return null;
  }

  private static Long baseDisp(Instruction ins, int operand, Register base) {
    var parts = ins.getOpObjects(operand);
    if (parts.length == 2 && base.equals(parts[0]) && parts[1] instanceof Scalar offset) {
      return offset.getSignedValue();
    }
    return null;
  }

  private static boolean isIndirectReg(Instruction ins, int operand, Register base) {
    var parts = ins.getOpObjects(operand);
    if (parts.length == 1 && base.equals(parts[0])) return true;
    return parts.length == 2 && base.equals(parts[0])
        && parts[1] instanceof Scalar offset && offset.getSignedValue() == 0;
  }

  private static boolean isMoveReg(Instruction ins, Register dst, Register src) {
    return is(ins, "MOV") && dst.equals(ins.getRegister(0)) && src.equals(ins.getRegister(1));
  }

  private static long scalar(Instruction ins, int operand) {
    var s = ins.getScalar(operand);
    return s == null ? Long.MIN_VALUE : s.getSignedValue();
  }

  /** Unique CALL_OVERRIDE_UNCONDITIONAL target resolved from a stable PP Code slot. */
  private static Address overrideCallTarget(Instruction call) {
    Address found = null;
    for (var ref : call.getReferencesFrom()) {
      if (ref.getReferenceType() != ghidra.program.model.symbol.RefType.CALL_OVERRIDE_UNCONDITIONAL) continue;
      if (found != null && !found.equals(ref.getToAddress())) return null;
      found = ref.getToAddress();
    }
    return found;
  }

  /** Direct CALL target, ignoring any FALL_THROUGH override added for x64
   * SuspendStub resume PCs (which also appear in Instruction.getFlows()).
   */
  private static Address directCallTarget(Instruction call) {
    Address found = null;
    for (var ref : call.getReferencesFrom()) {
      if (!ref.getReferenceType().isCall()) continue;
      if (found != null && !found.equals(ref.getToAddress())) return null;
      found = ref.getToAddress();
    }
    return found;
  }

  /** Structurally prove a Dart Thread slot's role from a single machine-code
   * idiom without relying on SDK offsets or snapshot metadata.
   */
  public static String proveThreadRole(Instruction ins, long offset) {
    if (ins == null || offset < 0) return null;
    var program = ins.getProgram();
    if (is(ins, "CALL") && ins.getFlowType().isComputed() && threadOffset(ins, 0) == offset) {
      if (isStackOverflowCall(ins)) return "stack_overflow_stub";
      if (isWriteBarrierWrapperCall(ins)) return "write_barrier_entry";
      return proveBarrierThreadCallRole(ins);
    }
    if (is(ins, "AND") && threadOffset(ins, 1) == offset && barrierCheck(ins) != null) {
      return "write_barrier_mask";
    }
    if (is(ins, "CMP") && threadOffset(ins, 1) == offset) {
      if (program.getRegister("RSP").equals(ins.getRegister(0))) {
        return isProvedStackLimitCompare(program, ins.getAddress()) ? "stack_limit" : null;
      }
      if (isBumpEndCompare(ins, offset)) return "end";
      return isSentinelCompare(ins) ? "sentinel" : null;
    }
    if (is(ins, "ADD") && threadOffset(ins, 1) == offset) {
      var dst = ins.getRegister(0);
      var prev = ins.getPrevious();
      if (dst != null && dst.getMinimumByteSize() == 8 && is(prev, "MOV")
          && ins.getAddress().equals(prev.getFallThrough())) {
        var low = prev.getRegister(0);
        if (low != null && low.getMinimumByteSize() == 4
            && dst.equals(low.getBaseRegister())
            && prev.getRegister(1) == null && prev.getScalar(1) == null) {
          return "heap_base";
        }
      }
      return null;
    }
    if (is(ins, "MOV") && threadOffset(ins, 1) == offset) {
      var dst = ins.getRegister(0);
      var next = ins.getNext();
      if (dst != null && next != null && next.getAddress().equals(ins.getFallThrough())) {
        if (isBumpTopLoad(ins, offset)) return "top";
        if (is(next, "CALL") && next.getFlowType().isComputed()) {
          var ops = next.getOpObjects(0);
          if ((ops.length == 3 || ops.length == 4) && dst.equals(ops[0])
              && ops[1] instanceof Register && ops[2] instanceof Scalar s && s.getValue() == 8) {
            return "dispatch_table";
          }
        }
        if (dst.getMinimumByteSize() == 8 && is(next, "MOV") && next.getRegister(0) != null) {
          Long disp = baseDisp(next, 1, dst);
          if (disp != null && disp >= 0 && disp % 8 == 0) {
            var valBase = next.getRegister(0).getBaseRegister();
            var check = next.getNext();
            if (check != null && check.getAddress().equals(next.getFallThrough())
                && is(check, "MOV") && check.getRegister(1) != null
                && valBase.equals(check.getRegister(1).getBaseRegister())) {
              check = check.getNext();
            }
            if (check != null && is(check, "CMP") && threadOffset(check, 1) >= 0
                && check.getRegister(0) != null
                && valBase.equals(check.getRegister(0).getBaseRegister())) {
              Address initTarget = sentinelInitTarget(check);
              if (initTarget != null) {
                if (stubLoadsThreadOffset(program, initTarget, offset)) {
                  return "field_table_values";
                }
                if (stubCallsThread(program, initTarget)) {
                  return "shared_field_table_values";
                }
              }
            }
          }
        }
        var rax = program.getRegister("RAX");
        var rbp = program.getRegister("RBP");
        var rsp = program.getRegister("RSP");
        var prev = ins.getPrevious();
        if (rax.equals(dst) && is(prev, "SUB") && ins.getAddress().equals(prev.getFallThrough())
            && rsp.equals(prev.getRegister(0)) && prev.getScalar(1) != null
            && is(next, "MOV") && rax.equals(next.getRegister(1))
            && Long.valueOf(-8L).equals(baseDisp(next, 0, rbp))) {
          return "null_object";
        }
        String boolRole = proveBoolRole(ins, dst, offset);
        if (boolRole != null) return boolRole;
      }
    }
    return null;
  }

  /** Structurally prove {@code THR->bool_true} and {@code THR->bool_false} from
   * Dart's SubtypeTestCache 3-way dispatch ({@code CMP reg, [THR+null]; JZ slow;
   * TEST reg8, 0x10; JZ L_true; JMP L_false}, where {@code L_true} and {@code L_false}
   * load {@code [THR+bool_true]} and {@code [THR+bool_false]} into the same register).
   * Because bit 4 ({@code Bool::kBoolValueBit}) is 0 for {@code true} and 1 for {@code false},
   * this distinguishes both slots with zero hardcoded offsets across Dart 2.10–3.14+.
   */
  private static String proveBoolRole(Instruction mov, Register dst, long offset) {
    var program = mov.getProgram();
    var listing = program.getListing();
    var target = mov.getAddress();
    var refs = program.getReferenceManager().getReferencesTo(target);
    while (refs.hasNext()) {
      var ref = refs.next();
      if (!ref.getReferenceType().isJump()) continue;
      var branch = listing.getInstructionAt(ref.getFromAddress());
      if (branch == null) continue;
      Instruction jcc;
      Instruction jmp;
      boolean fromJcc;
      if (is(branch, "JZ") || is(branch, "JNZ")) {
        jcc = branch;
        jmp = branch.getNext();
        if (!is(jmp, "JMP") || !jmp.getAddress().equals(jcc.getFallThrough())) continue;
        fromJcc = true;
      } else if (is(branch, "JMP")) {
        jmp = branch;
        jcc = branch.getPrevious();
        if (jcc == null || (!is(jcc, "JZ") && !is(jcc, "JNZ"))
            || !jmp.getAddress().equals(jcc.getFallThrough())) continue;
        fromJcc = false;
      } else {
        continue;
      }
      if (jcc.getFlows().length != 1 || jmp.getFlows().length != 1) continue;
      var test = jcc.getPrevious();
      if (!is(test, "TEST") || !jcc.getAddress().equals(test.getFallThrough())) continue;
      var testReg = test.getRegister(0);
      var testImm = test.getScalar(1);
      if (testReg == null || testImm == null || testImm.getUnsignedValue() != 0x10L) continue;
      var nullJcc = test.getPrevious();
      if (!is(nullJcc, "JZ") || !test.getAddress().equals(nullJcc.getFallThrough())) continue;
      var nullCmp = nullJcc.getPrevious();
      if (!is(nullCmp, "CMP") || !nullJcc.getAddress().equals(nullCmp.getFallThrough())) continue;
      var cmpReg = nullCmp.getRegister(0);
      long nullOff = threadOffset(nullCmp, 1);
      if (cmpReg == null || nullOff < 0 || nullOff == offset
          || !cmpReg.getBaseRegister().equals(testReg.getBaseRegister())) continue;
      Address otherAddr = fromJcc ? jmp.getFlows()[0] : jcc.getFlows()[0];
      var otherMov = listing.getInstructionAt(otherAddr);
      if (!is(otherMov, "MOV") || !dst.equals(otherMov.getRegister(0))) continue;
      long otherOff = threadOffset(otherMov, 1);
      if (otherOff < 0 || otherOff == offset || otherOff == nullOff) continue;
      boolean isZeroBit = fromJcc ? is(jcc, "JZ") : is(jcc, "JNZ");
      return isZeroBit ? "bool_true" : "bool_false";
    }
    return null;
  }

  private static boolean isStackOverflowCall(Instruction call) {
    var slow = slowFromCall(call, null);
    if (slow == null) return false;
    var program = call.getProgram();
    var refs = program.getReferenceManager().getReferencesTo(slow.entry().getAddress());
    if (!refs.hasNext() || slow.entry().getFallFrom() != null) return false;
    var listing = program.getListing();
    var branch = listing.getInstructionAt(refs.next().getFromAddress());
    if (refs.hasNext() || !is(branch, "JBE")
        || !slow.resume().equals(branch.getFallThrough())) return false;
    var cmp = branch.getPrevious();
    return is(cmp, "CMP") && branch.getAddress().equals(cmp.getFallThrough())
        && program.getRegister("RSP").equals(cmp.getRegister(0))
        && threadOffset(cmp, 1) >= 0;
  }

  private static boolean isWriteBarrierWrapperCall(Instruction call) {
    var mov = call.getPrevious();
    var push = mov == null ? null : mov.getPrevious();
    var pop = call.getNext();
    var ret = pop == null ? null : pop.getNext();
    if (push == null || pop == null || ret == null) return false;
    if (!call.getAddress().equals(mov.getFallThrough())
        || !mov.getAddress().equals(push.getFallThrough())
        || !pop.getAddress().equals(call.getFallThrough())
        || !ret.getAddress().equals(pop.getFallThrough())) return false;
    Register obj = is(push, "PUSH") ? push.getRegister(0) : null;
    return obj != null && obj.getMinimumByteSize() == 8
        && is(mov, "MOV") && obj.equals(mov.getRegister(0))
        && mov.getRegister(1) != null && mov.getRegister(1).getMinimumByteSize() == 8
        && is(pop, "POP") && obj.equals(pop.getRegister(0))
        && is(ret, "RET");
  }

  /** Structurally prove indirect THR write-barrier calls guarded by StoreBarrier
   * or ArrayStoreBarrier: array_write_barrier_entry, write_barrier_entry, or
   * per-register write_barrier_wrapper_<REG>. Zero hardcoded THR offsets.
   */
  private static String proveBarrierThreadCallRole(Instruction call) {
    var match = matchBarrierCall(null, call);
    if (match == null) return null;
    var program = call.getProgram();
    if (program.getRegister("RDX").equals(match.object())) {
      if (isArrayStoreBefore(null, match.check().mov(), match.after())) {
        return "array_write_barrier_entry";
      }
      var store = skipOptionalSmiCheck(match.check().mov(), match.after());
      if (is(store, "MOV") && baseDisp(store, 0, match.object()) != null) {
        return "write_barrier_entry";
      }
      return null;
    }
    if (match.pushes() == 0 && match.movedObject() == null) {
      return "write_barrier_wrapper_" + match.object().getName();
    }
    return null;
  }

  /** TryAllocate bump-pointer fast path:
   * MOV base, [THR+top]; ADD/LEA next, base; CMP next, [THR+end]; JNC/JAE slow; MOV [THR+top], next.
   */
  private static boolean isBumpTopLoad(Instruction mov, long topOffset) {
    Register base = mov.getRegister(0);
    if (base == null || base.getMinimumByteSize() != 8) return false;
    var adv = mov.getNext();
    if (adv == null || !adv.getAddress().equals(mov.getFallThrough())) return false;
    Register nextReg = bumpAdvance(adv, base);
    if (nextReg == null) return false;
    var cmp = adv.getNext();
    if (!is(cmp, "CMP") || !cmp.getAddress().equals(adv.getFallThrough())
        || !nextReg.equals(cmp.getRegister(0)) || threadOffset(cmp, 1) < 0
        || threadOffset(cmp, 1) == topOffset) return false;
    var jcc = cmp.getNext();
    if (jcc == null || !jcc.getAddress().equals(cmp.getFallThrough())
        || (!is(jcc, "JNC") && !is(jcc, "JAE")) || jcc.getFallThrough() == null) return false;
    var store = jcc.getNext();
    return is(store, "MOV") && store.getAddress().equals(jcc.getFallThrough())
        && threadOffset(store, 0) == topOffset && nextReg.equals(store.getRegister(1));
  }

  private static boolean isBumpEndCompare(Instruction cmp, long endOffset) {
    Register nextReg = cmp.getRegister(0);
    if (nextReg == null || nextReg.getMinimumByteSize() != 8) return false;
    var adv = cmp.getPrevious();
    var load = adv == null ? null : adv.getPrevious();
    if (load == null || !cmp.getAddress().equals(adv.getFallThrough())
        || !adv.getAddress().equals(load.getFallThrough())) return false;
    long topOffset = is(load, "MOV") ? threadOffset(load, 1) : -1;
    if (topOffset < 0 || topOffset == endOffset) return false;
    return isBumpTopLoad(load, topOffset);
  }

  private static Register bumpAdvance(Instruction ins, Register base) {
    Register dst = ins.getRegister(0);
    if (dst == null || dst.getMinimumByteSize() != 8) return null;
    if (is(ins, "ADD")) {
      if (base.equals(dst) && (ins.getScalar(1) != null || ins.getRegister(1) != null)) return dst;
      if (base.equals(ins.getRegister(1))) return dst;
    } else if (is(ins, "LEA")) {
      for (var obj : ins.getOpObjects(1)) {
        if (base.equals(obj)) return dst;
      }
    }
    return null;
  }

  /** Recognize CheckLateUninitialized / static late-init sentinel comparison:
   * CMP val, [THR + sentinel]; JNZ done / JZ slow -> MOV RDX/RSI, [PP + field]; CALL stub.
   */
  private static boolean isSentinelCompare(Instruction cmp) {
    if (sentinelInitTarget(cmp) != null) return true;
    if (!is(cmp, "CMP") || threadOffset(cmp, 1) < 0 || cmp.getRegister(0) == null) return false;
    var program = cmp.getProgram();
    var listing = program.getListing();
    var branch = cmp.getNext();
    if (branch == null || !branch.getAddress().equals(cmp.getFallThrough())) return false;
    Instruction slow = null;
    if (is(branch, "JNZ") && branch.getFallThrough() != null) {
      slow = listing.getInstructionAt(branch.getFallThrough());
    } else if (is(branch, "JZ") && branch.getFlows().length == 1) {
      slow = listing.getInstructionAt(branch.getFlows()[0]);
    }
    if (!is(slow, "MOV") || poolOffset(slow, 1) < 0 || slow.getFallThrough() == null) return false;
    var dst = slow.getRegister(0);
    var call = listing.getInstructionAt(slow.getFallThrough());
    if (!is(call, "CALL") || call.getFlowType().isComputed()) return false;
    Address target = directCallTarget(call);
    if (target == null) return false;
    if (program.getRegister("RSI").equals(dst)) {
      var after = call.getFallThrough() == null ? null : listing.getInstructionAt(call.getFallThrough());
      return after == null || is(after, "INT3") || is(after, "UD2");
    }
    return false;
  }

  private static Address sentinelInitTarget(Instruction cmp) {
    if (!is(cmp, "CMP") || threadOffset(cmp, 1) < 0 || cmp.getRegister(0) == null) return null;
    var program = cmp.getProgram();
    var listing = program.getListing();
    var branch = cmp.getNext();
    if (branch == null || !branch.getAddress().equals(cmp.getFallThrough())) return null;
    Instruction slow = null;
    if (is(branch, "JNZ") && branch.getFallThrough() != null) {
      slow = listing.getInstructionAt(branch.getFallThrough());
    } else if (is(branch, "JZ") && branch.getFlows().length == 1) {
      slow = listing.getInstructionAt(branch.getFlows()[0]);
    }
    if (!is(slow, "MOV") || poolOffset(slow, 1) < 0 || slow.getFallThrough() == null) return null;
    if (!program.getRegister("RDX").equals(slow.getRegister(0))) return null;
    var call = listing.getInstructionAt(slow.getFallThrough());
    if (!is(call, "CALL") || call.getFlowType().isComputed()) return null;
    Address target = directCallTarget(call);
    return target != null && pushesFieldAt(program, target, null) ? target : null;
  }

  private static boolean stubLoadsThreadOffset(Program program, Address entry, long offset) {
    var ins = program.getListing().getInstructionAt(entry);
    for (int i = 0; i < 16 && ins != null; i++) {
      if (is(ins, "MOV") && threadOffset(ins, 1) == offset) return true;
      if (is(ins, "RET") || ins.getFlowType().isJump() || ins.getFallThrough() == null) break;
      ins = program.getListing().getInstructionAt(ins.getFallThrough());
    }
    return false;
  }

  private static boolean stubCallsThread(Program program, Address entry) {
    var ins = program.getListing().getInstructionAt(entry);
    for (int i = 0; i < 16 && ins != null; i++) {
      if (is(ins, "CALL") && ins.getFlowType().isComputed() && threadOffset(ins, 0) >= 0) return true;
      if (is(ins, "RET") || ins.getFlowType().isJump() || ins.getFallThrough() == null) break;
      ins = program.getListing().getInstructionAt(ins.getFallThrough());
    }
    return false;
  }

  /** Decode GenerateWriteBarrierWrappersStub on x64: consecutive 5-instruction
   * mini-stubs (PUSH objReg; MOV objReg, srcReg; CALL [THR+off]; POP objReg; RET)
   * sharing one object register and one THR entry offset, followed only by padding.
   */
  static List<DartStubContracts.WrapperEntry> writeBarrierWrappers(
      Program program, Address start, Address end) {
    return writeBarrierWrappers(program, start, end, 2);
  }

  static String writeBarrierWrapperRegister(Program program, Function function) {
    if (function == null || function.getBody() == null
        || function.getBody().getNumAddressRanges() != 1) return null;
    var entries = writeBarrierWrappers(program,
        function.getBody().getMinAddress(), function.getBody().getMaxAddress(), 1);
    return entries.size() == 1 ? entries.getFirst().register() : null;
  }

  private static List<DartStubContracts.WrapperEntry> writeBarrierWrappers(
      Program program, Address start, Address end, int minEntries) {
    var block = program.getMemory().getBlock(start);
    if (block == null || !block.isExecute() || !block.isInitialized()
        || !block.contains(end) || end.subtract(start) > 4096) {
      return List.of();
    }
    var decoder = new ghidra.app.util.PseudoDisassembler(program);
    var entries = new ArrayList<DartStubContracts.WrapperEntry>();
    var seenRegs = new java.util.HashSet<String>();
    Register sharedObj = null;
    long sharedOff = -1;
    Address cur = start;
    try {
      while (cur.compareTo(end) <= 0) {
        var i0 = decoder.disassemble(cur);
        if (i0 == null) return List.of();
        if (isPadding(i0)) {
          cur = cur.add(i0.getLength());
          while (cur.compareTo(end) <= 0) {
            var pad = decoder.disassemble(cur);
            if (pad == null || !isPadding(pad)) return List.of();
            cur = cur.add(pad.getLength());
          }
          break;
        }
        var i1 = nextPseudo(decoder, i0, end);
        var i2 = nextPseudo(decoder, i1, end);
        var i3 = nextPseudo(decoder, i2, end);
        var i4 = nextPseudo(decoder, i3, end);
        if (i1 == null || i2 == null || i3 == null || i4 == null) return List.of();
        Register obj = is(i0, "PUSH") ? i0.getRegister(0) : null;
        if (obj == null || obj.getMinimumByteSize() != 8) return List.of();
        if (!is(i1, "MOV") || !obj.equals(i1.getRegister(0))) return List.of();
        Register src = i1.getRegister(1);
        if (src == null || src.getMinimumByteSize() != 8) return List.of();
        long off = is(i2, "CALL") && i2.getFlowType().isComputed() ? threadOffset(i2, 0) : -1;
        if (off < 0) return List.of();
        if (!is(i3, "POP") || !obj.equals(i3.getRegister(0)) || !is(i4, "RET")) return List.of();
        if (sharedObj == null) {
          sharedObj = obj;
          sharedOff = off;
        } else if (!sharedObj.equals(obj) || sharedOff != off) {
          return List.of();
        }
        if (!seenRegs.add(src.getName())) return List.of();
        Address entryEnd = i4.getMaxAddress();
        if (entryEnd.compareTo(end) > 0) return List.of();
        entries.add(new DartStubContracts.WrapperEntry(cur, entryEnd, src.getName(), off));
        cur = entryEnd.add(1);
      }
    } catch (ghidra.program.model.lang.InsufficientBytesException
        | ghidra.program.model.lang.UnknownInstructionException
        | ghidra.program.model.lang.UnknownContextException e) {
      return List.of();
    }
    return entries.size() >= minEntries ? List.copyOf(entries) : List.of();
  }

  private static Instruction nextPseudo(ghidra.app.util.PseudoDisassembler decoder,
      Instruction prev, Address end)
      throws ghidra.program.model.lang.InsufficientBytesException,
             ghidra.program.model.lang.UnknownInstructionException,
             ghidra.program.model.lang.UnknownContextException {
    if (prev == null) return null;
    Address next = prev.getMaxAddress().add(1);
    return next.compareTo(end) > 0 ? null : decoder.disassemble(next);
  }

  private static boolean isPadding(Instruction ins) {
    return is(ins, "NOP") || is(ins, "INT3") || is(ins, "UD2");
  }

  private static boolean is(Instruction ins, String mnemonic) {
    return ins != null && mnemonic.equals(ins.getMnemonicString());
  }
}
