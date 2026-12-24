package ghidart.snapshot;

import ghidra.program.model.address.Address;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;

/** dart_entry.h ArgumentsDescriptor. Logical positions exclude the optional
 * type vector. Named entries are sorted by name, not by stack position. */
public record DartArguments(int registers, List<String> stack, int stackReceiverSlot, boolean hasTypeVector) {
  // Both managed cspecs reserve 500 bytes for outgoing stack parameters.
  private static final int STACK_WORDS = 500 / Long.BYTES;
  private static final int HEADER = 4;
  private static final int MAX_REFS = 1 + HEADER + 2 * STACK_WORDS + 1;

  public static DartArguments read(DartObjectFacts facts, Address load) {
    var slot = DartPoolValues.resolve(facts.program(), load);
    if (slot == null || !slot.stable()) return null;
    if (slot.kind() != DartPoolValues.Kind.BASE_OBJECT
        && slot.kind() != DartPoolValues.Kind.IMMUTABLE_LIST) return null;
    return readDescriptor(facts, slot.targetRecord());
  }

  /** Decode an ArgumentsDescriptor directly from its L2 object record (either
   * a cached BaseObject descriptor or an ImmutableArray descriptor). */
  public static DartArguments readDescriptor(DartObjectFacts facts, Address record) {
    if (facts == null || record == null) return null;
    var list = facts.resolve(record);
    if (list == null || list.json() == null) return null;
    var json = list.json();
    if (json.has("cachedDescriptor") && json.get("cachedDescriptor").isJsonObject()) {
      var descriptor = json.getAsJsonObject("cachedDescriptor");
      long count = descriptor.get("count").getAsLong();
      return decode(List.of(descriptor.get("types").getAsLong(), count, count, count));
    }
    if (!DartObjectFacts.matchesCid(list.cids(), "immutableArray", list.cid())) return null;
    var refs = DartObjectFacts.serializedRefs(json);
    // Array type arguments precede the elements. Bound the descriptor to
    // the stack space representable by our managed compiler model.
    if (refs == null || refs.size() < HEADER + 2 || refs.size() > MAX_REFS) return null;
    var items = new ArrayList<Object>();
    for (int i = 1; i < refs.size(); i++) {
      var item = facts.resolve(facts.refAddress(list.address(), refs.get(i).getAsInt()));
      if (item == null) return null;
      if (i == refs.size() - 1) {
        if (!"null".equals(facts.baseRole(item))) return null;
      } else if (item.json() == null) return null;
      else if (item.json().has("integer")) items.add(item.json().get("integer").getAsLong());
      else items.add(DartPoolValues.readObjectString(facts, item.json()));
    }
    return decode(items);
  }

  // dart_entry.cc: ArgumentsDescriptor::Init enumerates counts within
  // each type-argument length. Only all-stack positional calls are cached.
  record Cached(int types, int count) {}

  static Cached cached(int index, int extent, com.google.gson.JsonObject layout) {
    if (index < 0 || layout == null) return null;
    var maxima = layout.getAsJsonArray("maxArguments");
    int start = 0;
    Cached result = null;
    for (int types = 0; types < maxima.size(); types++) {
      int end = start + maxima.get(types).getAsInt() + 1;
      if (index >= start && index < end) result = new Cached(types, index - start);
      start = end;
    }
    // app_snapshot.cc: cached ICData immediately follows the descriptors.
    return extent == start + layout.get("icData").getAsInt() ? result : null;
  }

  // One CPU word per positional register, with all named arguments on
  // the stack. Verify actual locations separately at the call instruction.
  static DartArguments decode(List<?> items) {
    if (items.size() < HEADER || !(items.get(0) instanceof Long types)
        || !(items.get(1) instanceof Long count) || !(items.get(2) instanceof Long size)
        || !(items.get(3) instanceof Long positional)) return null;
    if (types < 0 || count < 0 || size < 0 || size > STACK_WORDS || size > count
        || count - size > Integer.MAX_VALUE
        || positional < 0 || positional > count || items.size() != HEADER + 2 * (count - positional)) return null;
    int registers = (int) (count - size);
    if (registers > positional || types > 0 && registers != 0) return null;
    var stack = new ArrayList<String>();
    for (int i = 0; i < size; i++) stack.add("arg" + (count - i - 1));
    if (types > 0) stack.add("typeArguments");
    if (stack.size() > STACK_WORDS) return null;
    var seen = new HashSet<Long>();
    var names = new HashSet<String>();
    for (int i = HEADER; i < items.size(); i += 2) {
      if (!(items.get(i) instanceof String name) || name.isBlank() || !names.add(name)
          || !(items.get(i + 1) instanceof Long pos) || pos < positional || pos >= count
          || !seen.add(pos)) return null;
      stack.set((int) (count - pos - 1), name);
    }
    // The receiver is positional argument zero at a dispatch site. Compute
    // its location from the descriptor, never from user-supplied names.
    int receiver = registers == 0 && positional > 0 ? size.intValue() - 1 : -1;
    return new DartArguments(registers, List.copyOf(stack), receiver, types > 0);
  }
}
