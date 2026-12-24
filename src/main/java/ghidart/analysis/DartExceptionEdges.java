package ghidart.analysis;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.util.exception.CancelledException;
import ghidra.util.exception.DuplicateNameException;
import ghidra.util.task.TaskMonitor;
import java.util.Map;

/**
 * Persisted, validated Dart try-site to catch-handler edges recovered from
 * serialized PcDescriptors and ExceptionHandlers tables.
 *
 * <p>Consumed by {@link DartPcodeInjectLibrary} during decompilation to expose
 * VM-dispatched exception paths without mutating machine instructions or
 * inventing speculative edges.
 */
public final class DartExceptionEdges {
  public static final String PROPERTY = "ghidart.tryHandlers";

  private DartExceptionEdges() {}

  /** Replace persisted try edges within {@code ranges} with validated entries. */
  public static int publish(Program program, AddressSetView ranges,
      Map<Address, Address> callToHandler, TaskMonitor monitor) throws CancelledException {
    var properties = program.getUsrPropertyManager();
    var map = properties.getStringPropertyMap(PROPERTY);
    if (map == null) {
      if (callToHandler.isEmpty()) return 0;
      try {
        map = properties.createStringPropertyMap(PROPERTY);
      } catch (DuplicateNameException e) {
        throw new IllegalStateException(e);
      }
    }
    for (var it = map.getPropertyIterator(ranges); it.hasNext();) {
      monitor.checkCancelled();
      map.remove(it.next());
    }
    int count = 0;
    for (var entry : callToHandler.entrySet()) {
      monitor.checkCancelled();
      map.add(entry.getKey(), entry.getValue().toString());
      count++;
    }
    return count;
  }

  /** Return the validated catch-handler address for a call site inside the same
   * function body, or {@code null} when this call has no proved handler.
   */
  public static Address handlerForCall(Program program, Address callSite) {
    if (program == null || callSite == null) return null;
    var map = program.getUsrPropertyManager().getStringPropertyMap(PROPERTY);
    if (map == null) return null;
    String value = map.getString(callSite);
    if (value == null || value.isEmpty()) return null;
    Address handler = program.getAddressFactory().getAddress(value);
    if (handler == null) return null;
    Function owner = program.getFunctionManager().getFunctionContaining(callSite);
    if (owner == null || !owner.getBody().contains(handler)) return null;
    if (program.getListing().getInstructionAt(handler) == null) return null;
    return handler;
  }

  /**
   * Single source of truth for whether {@link DartPcodeInjectLibrary} will
   * actually inject a conditional exception transfer at {@code callSite}.
   * Requires both a validated handler and a valid fallthrough instruction
   * inside {@code owner}'s body.
   */
  public static Address injectableHandlerForCall(Program program, Function owner, Address callSite) {
    if (program == null || owner == null || callSite == null) return null;
    Address handler = handlerForCall(program, callSite);
    if (handler == null || !owner.getBody().contains(handler)) return null;
    var ins = program.getListing().getInstructionAt(callSite);
    if (ins == null) return null;
    var fallThru = ins.getFallThrough();
    if (fallThru == null || !owner.getBody().contains(fallThru)
        || program.getListing().getInstructionAt(fallThru) == null) {
      return null;
    }
    return handler;
  }

  /** True iff at least one actually injectable try edge within {@code function} targets {@code handler}. */
  public static boolean hasWiredEdgeTo(Program program, Function function, Address handler) {
    if (program == null || function == null || handler == null) return false;
    var map = program.getUsrPropertyManager().getStringPropertyMap(PROPERTY);
    if (map == null) return false;
    String expected = handler.toString();
    for (var it = map.getPropertyIterator(function.getBody()); it.hasNext();) {
      Address site = it.next();
      if (expected.equals(map.getString(site))
          && handler.equals(injectableHandlerForCall(program, function, site))) {
        return true;
      }
    }
    return false;
  }
}
