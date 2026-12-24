package ghidart.analysis;

import ghidart.target.DartTarget;
import ghidra.pcode.opbehavior.BinaryOpBehavior;
import ghidra.pcode.opbehavior.OpBehaviorFactory;
import ghidra.pcode.opbehavior.UnaryOpBehavior;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import java.util.HashMap;
import java.util.HashSet;
import java.util.IdentityHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;

/** Evaluate one SSA graph. Function discovery has no dispatch table, while
 * value analysis can supply a scoped lookup after the functions are known.
 * Neither path reads memory contents or modifies the program.
 */
final class DartSsaValues {
  static final int ALTERNATIVES = 8;
  record Term(String origin, long value) {}

  @FunctionalInterface
  interface Dispatch {
    Address dispatchTarget(Address site, long index);
  }

  private final DartTarget architecture;
  private final Address pool;
  private final Address thread;
  private final Address dispatch;
  private final Function function;
  final TaskMonitor monitor;
  private final Map<Varnode, Set<Term>> cache = new HashMap<>();
  private final Set<Varnode> classIds = new HashSet<>();
  private final Set<Varnode> pending = new HashSet<>();

  private final Dispatch tables;

  static PcodeOp classIdLoad(PcodeOp mask, int bits) {
    // A logical shift of the 32-bit tags word already removes all
    // non-CID bits. Wider loads also need to discard the upper word.
    PcodeOp shift = mask;
    if (mask.getOpcode() == PcodeOp.INT_AND && mask.getInput(1).isConstant()
        && mask.getInput(1).getOffset() == (1L << bits) - 1) {
      shift = mask.getInput(0).getDef();
    } else if (mask.getOpcode() != PcodeOp.INT_RIGHT || mask.getOutput().getSize() != 4) {
      return null;
    }
    if (shift == null || shift.getOpcode() != PcodeOp.INT_RIGHT
        || !shift.getInput(1).isConstant() || shift.getInput(1).getOffset() != Integer.SIZE - bits) return null;
    var load = shift.getInput(0).getDef();
    if (load == null || load.getOpcode() != PcodeOp.LOAD || load.getOutput().getSize() < 4) return null;
    return load;
  }

  private static PcodeOp definition(Varnode node) {
    var op = node.getDef();
    for (int i = 0; i < 8 && op != null; i++) {
      if (op.getOpcode() != PcodeOp.COPY && op.getOpcode() != PcodeOp.CAST) return op;
      if (op.getInput(0).getSize() != op.getOutput().getSize()) return null;
      op = op.getInput(0).getDef();
    }
    return null;
  }

  boolean dispatchLoad(Varnode target) throws CancelledException {
    var load = definition(target);
    if (load == null || load.getOpcode() != PcodeOp.LOAD) return false;
    var addresses = read(load.getInput(1));
    return !addresses.isEmpty() && addresses.stream().allMatch(t -> dispatchBase(load, t));
  }

  static Varnode classIndex(Varnode index) {
    var op = index.getDef();
    // With a typed GDT, Ghidra folds the selector displacement into
    // PTRADD(table, cid +/- constant, 8). SSA already includes it in the slot.
    if (op != null && (op.getOpcode() == PcodeOp.INT_ADD || op.getOpcode() == PcodeOp.INT_SUB)
        && op.getInput(1).isConstant()) {
      index = op.getInput(0);
      op = index.getDef();
    }
    if (op != null && op.getOpcode() == PcodeOp.INT_ZEXT) index = op.getInput(0);
    return index;
  }

  record DispatchCall(Varnode receiver, long selectorSlot) {}

  // A runtime CID still tells us which object selects the method. Keep
  // that evidence separate from the finite targets used to type a call.
  Varnode dispatchReceiver(Varnode target) throws CancelledException {
    var call = dispatchCall(target);
    return call == null ? null : call.receiver();
  }

  /** Extract receiver and serialized GDT selector slot from a GDT CALLIND target. */
  DispatchCall dispatchCall(Varnode target) throws CancelledException {
    var load = definition(target);
    if (lookup == null || load == null || load.getOpcode() != PcodeOp.LOAD) return null;
    var table = load.getInput(1).getDef();
    if (table == null || table.getOpcode() != PcodeOp.PTRADD
        || !table.getInput(2).isConstant() || table.getInput(2).getOffset() != 8) return null;
    var base = read(table.getInput(0));
    if (base.size() != 1) return null;
    var term = base.iterator().next();
    if (architecture == DartTarget.ARM64) {
      if (!"GDT".equals(term.origin())) return null;
    } else {
      var call = function.getProgram().getListing().getInstructionAt(load.getSeqnum().getTarget());
      if (!DartX64Helpers.dispatchBase(call, term.origin())) return null;
    }
    Varnode idx = table.getInput(1);
    var idxOp = idx.getDef();
    if (idxOp != null && idxOp.getOpcode() == PcodeOp.INT_ZEXT) {
      idx = idxOp.getInput(0);
      idxOp = idx.getDef();
    }
    long selectorDelta = 0;
    if (idxOp != null && idxOp.getOpcode() == PcodeOp.INT_ADD) {
      if (idxOp.getInput(1).isConstant()) {
        selectorDelta = idxOp.getInput(1).getOffset();
        idx = idxOp.getInput(0);
      } else if (idxOp.getInput(0).isConstant()) {
        selectorDelta = idxOp.getInput(0).getOffset();
        idx = idxOp.getInput(1);
      }
    } else if (idxOp != null && idxOp.getOpcode() == PcodeOp.INT_SUB && idxOp.getInput(1).isConstant()) {
      selectorDelta = -idxOp.getInput(1).getOffset();
      idx = idxOp.getInput(0);
    }
    idxOp = idx.getDef();
    if (idxOp != null && idxOp.getOpcode() == PcodeOp.INT_ZEXT) {
      idx = idxOp.getInput(0);
      idxOp = idx.getDef();
    }
    var header = idxOp == null ? null : classIdLoad(idxOp, cidBits);
    if (header == null) return null;
    var address = definition(header.getInput(1));
    if (address == null || address.getNumInputs() != 2 || !address.getInput(1).isConstant()) return null;
    long delta = address.getInput(1).getOffset();
    Varnode receiver = switch (address.getOpcode()) {
      case PcodeOp.INT_ADD, PcodeOp.PTRSUB -> delta == -1 ? address.getInput(0) : null;
      case PcodeOp.INT_SUB -> delta == 1 ? address.getInput(0) : null;
      default -> null;
    };
    if (receiver == null) return null;
    long selectorSlot = architecture.dispatchSlot(term.value() + selectorDelta * 8L);
    return new DispatchCall(receiver, selectorSlot);
  }

  private boolean dispatchBase(PcodeOp load, Term term) {
    if (architecture == DartTarget.ARM64) return "GDT".equals(term.origin());
    if (term.origin() == null || !term.origin().startsWith("THR_TABLE:")) return false;
    var call = function.getProgram().getListing().getInstructionAt(load.getSeqnum().getTarget());
    return DartX64Helpers.dispatch(call, term.origin(), load.getInput(1), classIds);
  }

  DartSsaValues(Program program, Function function, TaskMonitor monitor) {
    this(program, function, monitor, null);
  }

  DartSsaValues(Program program, Function function, TaskMonitor monitor,
      Dispatch tables) {
    architecture = DartTarget.of(program);
    pool = program.getRegister("PP").getAddress();
    thread = program.getRegister("THR").getAddress();
    var gdt = program.getRegister("GDT");
    dispatch = gdt == null ? null : gdt.getAddress();
    this.function = function;
    this.monitor = monitor;
    this.tables = tables;
  }

  @FunctionalInterface
  interface ClassIds {
    Set<Integer> read(PcodeOp extraction) throws CancelledException;
  }

  private ClassIds lookup;
  private int cidBits;

  void resolveClassIdsWith(int bits, ClassIds lookup) {
    cidBits = bits;
    this.lookup = lookup;
  }

  // A partial target set cannot establish a return type or a call contract.
  Set<Address> knownFunctions(Set<Term> targets) {
    var program = function.getProgram();
    var entries = new LinkedHashSet<Address>();
    for (var target : targets) {
      if (target.origin() != null || !architecture.aligned(target.value())) return Set.of();
      var address = program.getAddressFactory().getDefaultAddressSpace().getAddress(target.value());
      var block = program.getMemory().getBlock(address);
      if (block == null || !block.isExecute()
          || program.getFunctionManager().getFunctionAt(address) == null) return Set.of();
      entries.add(address);
    }
    return entries;
  }

  Set<Term> read(Varnode node) throws CancelledException {
    monitor.checkCancelled();
    if (node.getSize() > 8) return Set.of();
    if (node.isConstant()) return Set.of(new Term(null, node.getOffset()));
    if (cache.containsKey(node)) return cache.get(node);
    if (pending.size() >= 64 || !pending.add(node)) return Set.of();
    Set<Term> result;
    try {
      result = evaluate(node);
    } finally {
      pending.remove(node);
    }
    // When call effects prevent a parameter/object identity proof, keep the
    // actual SSA local value as the base. Never merge it with ARG or a class.
    if (result.isEmpty() && node.getSize() == 8 && node.getAddress().isStackAddress()
        && !node.isInput() && node.getDef() != null) {
      result = Set.of(new Term("LOCAL:" + function.getEntryPoint() + ":"
          + node.getOffset() + "@" + node.getDef().getSeqnum(), 0));
    }
    cache.put(node, result);
    return result;
  }

  // A packed barrier mask and a compressed-pointer base can both use a
  // shift by 32. Only the incoming heap register proves a restored base.
  static boolean isHeapBase(Program program, PcodeOp op) {
    if (op.getOpcode() != PcodeOp.INT_LEFT || !op.getInput(1).isConstant()
        || op.getInput(1).getOffset() != 32) return false;
    var base = op.getInput(0);
    var register = DartTarget.heapBase(program);
    return register != null && base.getSize() == 8 && base.getDef() == null
        && base.getAddress().equals(register.getAddress());
  }

  private Set<Term> evaluate(Varnode node) throws CancelledException {
    var op = node.getDef();
    if (node.getSize() == 8 && node.getAddress().equals(pool)
        && (op == null && node.isInput() || op != null
            && (op.getOpcode() == PcodeOp.LOAD || op.getOpcode() == PcodeOp.INDIRECT))) {
      String source = op == null ? "input@" + function.getEntryPoint()
          : "definition@" + op.getSeqnum();
      return Set.of(new Term("PP:" + source, architecture.poolTag()));
    }
    if (node.isInput() && node.getSize() == 8) {
      if (node.getAddress().equals(dispatch)) {
        return Set.of(new Term("GDT", 0));
      }
      if (node.getAddress().equals(thread)) {
        return Set.of(new Term("THR", 0));
      }
    }
    if (op == null && node.isInput() && node.getSize() == 8
        && node.getHigh() instanceof ghidra.program.model.pcode.HighParam parameter) {
      return Set.of(new Term("ARG:" + parameter.getSlot(), 0));
    }
    if (op == null) return Set.of();
    // Only the extracted CID is known. The rest of the header is runtime state.
    if (lookup != null && (op.getOpcode() == PcodeOp.INT_RIGHT || op.getOpcode() == PcodeOp.INT_AND)) {
      var ids = lookup.read(op);
      if (!ids.isEmpty()) {
        classIds.add(node);
        var terms = new LinkedHashSet<Term>();
        for (int id : ids) terms.add(new Term(null, id));
        return Set.copyOf(terms);
      }
    }
    if (op.getOpcode() == PcodeOp.LOAD && node.getSize() == 8) {
      var addresses = read(op.getInput(1));
      var result = new LinkedHashSet<Term>();
      for (var address : addresses) {
        if (tables != null && dispatchBase(op, address) && address.value() % 8 == 0) {
          // The serialized table is indexed from its start, not GDT itself.
          Address target = tables.dispatchTarget(op.getSeqnum().getTarget(), architecture.dispatchSlot(address.value()));
          if (target == null) return Set.of();
          result.add(new Term(null, target.getOffset()));
        } else if ("THR".equals(address.origin()) && address.value() >= 0
            && address.value() <= 0xffff && address.value() % 8 == 0) {
          result.add(new Term("THR_TABLE:" + Long.toHexString(address.value()), 0));
        } else return Set.of();
      }
      return Set.copyOf(result);
    }
    if (op.getOpcode() == PcodeOp.MULTIEQUAL) {
      Set<Term> result = null;
      for (var input : op.getInputs()) {
        var part = read(input);
        if (part.isEmpty()) return Set.of();
        if (result == null) result = new LinkedHashSet<>(part);
        else if (!result.equals(part)) {
          if (result.stream().anyMatch(t -> t.origin() != null)
              || part.stream().anyMatch(t -> t.origin() != null)) return Set.of();
          result.addAll(part);
        }
        if (result.size() > ALTERNATIVES) return Set.of();
      }
      return result == null ? Set.of() : Set.copyOf(result);
    }
    if (op.getOpcode() == PcodeOp.COPY || op.getOpcode() == PcodeOp.CAST) {
      var source = read(op.getInput(0));
      return op.getInput(0).getSize() == node.getSize() ? source : Set.of();
    }
    var left = op.getNumInputs() == 0 ? Set.<Term>of() : read(op.getInput(0));
    if (left.isEmpty()) return Set.of();
    var right = op.getNumInputs() < 2 ? Set.<Term>of() : read(op.getInput(1));
    // Do not manufacture cross-products between correlated SSA merges.
    if (left.size() > 1 && right.size() > 1) return Set.of();
    var result = new LinkedHashSet<Term>();
    for (var a : left) {
      if (op.getNumInputs() == 1) {
        var behavior = OpBehaviorFactory.getOpBehavior(op.getOpcode());
        if (a.origin() != null || !(behavior instanceof UnaryOpBehavior unary)) return Set.of();
        result.add(new Term(null, unary.evaluateUnary(
            node.getSize(), op.getInput(0).getSize(), a.value())));
      } else {
        for (var b : right) {
          Term value = binary(node, op, a, b);
          if (value == null) return Set.of();
          result.add(value);
          if (result.size() > ALTERNATIVES) return Set.of();
        }
      }
    }
    return Set.copyOf(result);
  }

  private Term binary(Varnode node, PcodeOp op, Term a, Term b) throws CancelledException {
    int code = op.getOpcode();
    if (code == PcodeOp.PTRADD) {
      var scale = read(op.getInput(2));
      if (scale.size() != 1 || scale.iterator().next().origin() != null) return null;
      long factor = scale.iterator().next().value();
      // Native pointer normalization may put an address in the index input
      // with scale 1 and a constant base. Scaling a symbolic pointer is invalid.
      if (b.origin() != null && factor != 1) return null;
      b = new Term(b.origin(), b.value() * factor);
      code = PcodeOp.INT_ADD;
    } else if (code == PcodeOp.PTRSUB) code = PcodeOp.INT_ADD;
    if (a.origin() != null || b.origin() != null) {
      if (node.getSize() != 8) return null;
      if (code == PcodeOp.INT_ADD && (a.origin() == null || b.origin() == null)) {
        return new Term(a.origin() == null ? b.origin() : a.origin(), a.value() + b.value());
      }
      if (code == PcodeOp.INT_SUB && a.origin() != null && b.origin() == null) {
        return new Term(a.origin(), a.value() - b.value());
      }
      return null;
    }
    var behavior = OpBehaviorFactory.getOpBehavior(code);
    if (!(behavior instanceof BinaryOpBehavior binary)) return null;
    try {
      return new Term(null, binary.evaluateBinary(node.getSize(), op.getInput(0).getSize(),
          a.value(), b.value()));
    } catch (ArithmeticException e) {
      return null;
    }
  }

  /** Complete finite SSA targets for CFG discovery, before function ownership. */
  static Map<Address, Set<Address>> jumpTargets(Program program, Function function,
      HighFunction high, TaskMonitor monitor) throws CancelledException {
    var values = new DartSsaValues(program, function, monitor);
    var result = new HashMap<Address, Set<Address>>();
    var operations = high.getPcodeOps();
    while (operations.hasNext()) {
      monitor.checkCancelled();
      var op = operations.next();
      // A branch out of the temporary function body is often normalized into
      // a tail CALLIND. Use its target only when the actual instruction is a
      // computed jump; never reinterpret a machine CALL as a CFG successor.
      if (op.getOpcode() != PcodeOp.BRANCHIND && op.getOpcode() != PcodeOp.CALLIND
          && op.getOpcode() != PcodeOp.CALL) continue;
      Address site = op.getSeqnum().getTarget();
      var instruction = program.getListing().getInstructionAt(site);
      if (!function.getBody().contains(site) || instruction == null
          || !instruction.getFlowType().isComputed()
          || !instruction.getFlowType().isJump()) continue;
      var target = op.getInput(0);
      var terms = target.isAddress() ? Set.of(new Term(null, target.getOffset()))
          : values.read(target);
      if (terms.isEmpty() || terms.stream().anyMatch(t -> t.origin() != null)) continue;
      var targets = new LinkedHashSet<Address>();
      for (var term : terms) {
        targets.add(program.getAddressFactory().getDefaultAddressSpace().getAddress(term.value()));
      }
      result.put(site, Set.copyOf(targets));
    }
    return result;
  }

  /** Index each visited block once per SSA pass. A later store may alias
   * any earlier one, and a call can change memory even without a visible store.
   */
  static final class Loads {
    private final Map<PcodeOp, PcodeOp> preceding = new IdentityHashMap<>();

    private void scan(PcodeOp load) {
      PcodeOp previous = null;
      var operations = load.getParent().getIterator();
      while (operations.hasNext()) {
        var op = operations.next();
        switch (op.getOpcode()) {
          case PcodeOp.STORE -> previous = op;
          case PcodeOp.CALL, PcodeOp.CALLIND, PcodeOp.CALLOTHER, PcodeOp.INDIRECT -> previous = null;
          case PcodeOp.LOAD -> preceding.put(op, previous);
        }
      }
    }

    PcodeOp storedValue(PcodeOp load) {
      if (!preceding.containsKey(load)) scan(load);
      var previous = preceding.get(load);
      return previous != null && previous.getInput(2).getSize() == load.getOutput().getSize()
          && sameAddress(previous.getInput(0), load.getInput(0), 0)
          && sameAddress(previous.getInput(1), load.getInput(1), 0) ? previous : null;
    }
  }

  private static boolean sameAddress(Varnode a, Varnode b, int depth) {
    if (a == b) return true;
    if (depth >= 8 || a.getSize() != b.getSize()) return false;
    if (a.isConstant() || b.isConstant())
      return a.isConstant() && b.isConstant() && a.getOffset() == b.getOffset();
    var left = a.getDef();
    var right = b.getDef();
    if (left != null && (left.getOpcode() == PcodeOp.COPY || left.getOpcode() == PcodeOp.CAST))
      return sameAddress(left.getInput(0), b, depth + 1);
    if (right != null && (right.getOpcode() == PcodeOp.COPY || right.getOpcode() == PcodeOp.CAST))
      return sameAddress(a, right.getInput(0), depth + 1);
    if (left == null || right == null || left.getOpcode() != right.getOpcode()
        || left.getNumInputs() != right.getNumInputs()
        || !Set.of(PcodeOp.INT_ADD, PcodeOp.INT_SUB, PcodeOp.PTRADD, PcodeOp.PTRSUB).contains(left.getOpcode())) return false;
    for (int i = 0; i < left.getNumInputs(); i++)
      if (!sameAddress(left.getInput(i), right.getInput(i), depth + 1)) return false;
    return true;
  }
}
