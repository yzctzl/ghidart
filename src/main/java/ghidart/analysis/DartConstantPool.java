/** Stable Dart object-pool values for Ghidra's native constant-pool operation. */
package ghidart.analysis;

import ghidart.snapshot.DartObjectGraph;
import ghidart.snapshot.DartPoolValues;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.CategoryPath;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DoubleDataType;
import ghidra.program.model.data.QWordDataType;
import ghidra.program.model.data.TypedefDataType;
import ghidra.program.model.data.UnsignedLongLongDataType;
import ghidra.program.model.lang.ConstantPool;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.RefType;

/**
 * Exposes validated, non-patchable Dart ObjectPool values to Ghidra's native
 * {@code CPOOLREF} pipeline.
 *
 * <p>Soundness invariants:
 * <ul>
 *   <li>Only non-patchable (fixed) pool entries are lifted; patchable, EMPTY,
 *       and NATIVE slots remain ordinary memory loads.</li>
 *   <li>Only raw {@code IMMEDIATE} entries use {@link ConstantPool#PRIMITIVE}
 *       for constant folding. Boxed {@code Mint}/{@code Double} heap objects
 *       remain opaque tagged tokens so pointer dereferences are never lied about.</li>
 *   <li>Floating-point loads ({@code MOVSD}, ARM64 {@code ldr dN}) lift only
 *       fixed {@code IMMEDIATE} entries and expose them as {@code double}.</li>
 * </ul>
 */
public final class DartConstantPool extends ConstantPool {
  private static final long EXPORTED_SLOT = Long.MIN_VALUE;
  private static final long FLOAT_LOAD = 1L << 62;
  private static final long BOOL_CONST_FLAG = 1L << 61;
  static final long BOOL_TRUE_KEY = BOOL_CONST_FLAG | 1L;
  static final long BOOL_FALSE_KEY = BOOL_CONST_FLAG;
  private static final long KEY_MASK = ~(EXPORTED_SLOT | FLOAT_LOAD | BOOL_CONST_FLAG);
  private final Program program;

  DartConstantPool(Program program) { this.program = program; }

  /** The same evidence decision drives native lifting and the user's explanation.
   * A recorded initial value alone does not prove a slot remains constant at runtime.
   */
  public record Evidence(Address slot, String value, String explanation, int tag,
      String sourceKind, long immediate, String typeName) {
    public Evidence(Address slot, String value, String explanation) {
      this(slot, value, explanation, STRING_LITERAL, "string", 0L, "DartStringRef");
    }

    public boolean liftable() {
      return value != null && tag >= 0;
    }

    public boolean isStringLiteral() {
      return tag == STRING_LITERAL && value != null;
    }
  }

  static Long reference(Program program, Address site) {
    return reference(program, site, false);
  }

  static Long reference(Program program, Address site, boolean floatLoad) {
    var evidence = evidence(program, site);
    if (!evidence.liftable()) return null;
    if (floatLoad && evidence.tag() != PRIMITIVE) return null;
    var slot = evidence.slot();
    if (slot == null) return null;
    long key = slot.getAddressSpace().isOverlaySpace()
        ? EXPORTED_SLOT | slot.getOffset() : slot.getOffset();
    if (floatLoad) key |= FLOAT_LOAD;
    return key;
  }

  public static Evidence evidence(Program program, Address site) {
    var facts = program.getUsrPropertyManager().getStringPropertyMap(DartObjectGraph.FACTS);
    Address modelRecord = DartObjectGraph.slotPeer(program, site);
    if (facts != null && modelRecord != null && facts.hasProperty(modelRecord)) {
      return fromSlotRecord(program, modelRecord);
    }
    String raw = facts == null ? null : facts.getString(site);
    if (raw != null && raw.contains("\"poolRef\"")) {
      return fromSlotRecord(program, site);
    }
    Address slot = null;
    for (var edge : DartObjectGraph.from(program, site)) {
      if (edge.getReferenceType() != RefType.READ) continue;
      if (slot != null) {
        return notLiftable(null,
            "Several read targets are recorded; one stable pool identity has not been established.");
      }
      slot = edge.getToAddress();
    }
    if (slot != null) return fromSlotRecord(program, slot);
    var model = program.getMemory().getBlock("DartSlots_PP");
    if (model != null) {
      if (model.contains(site)) return exportedString(program, site);
      for (var ref : program.getReferenceManager().getReferencesFrom(site)) {
        if (ref.getReferenceType() != RefType.READ || !model.contains(ref.getToAddress())
            || DartObjectGraph.slotPeer(program, ref.getToAddress()) != null) continue;
        if (slot != null) return notLiftable(null, "Several exported pool slots are read here.");
        slot = ref.getToAddress();
      }
      if (slot != null) return exportedString(program, slot);
    }
    Boolean boolValue = arm64BoolConstant(program, site);
    if (boolValue != null) {
      return new Evidence(null, boolValue ? "DartTrue" : "DartFalse",
          "Dart ARM64 Bool::" + (boolValue ? "True (NULL + 0x20)" : "False (NULL + 0x30)") + " singleton.",
          POINTER_FIELD, "bool", boolValue ? 1L : 0L, "DartBoolRef");
    }
    return notLiftable(null, "No validated pool read is recorded here.");
  }

  /** Recognize Dart ARM64 Bool singleton materialization ({@code add xD, NULL, #0x20/#0x30}). */
  static Boolean arm64BoolConstant(Program program, Address site) {
    if (program == null || site == null
        || ghidart.target.DartTarget.of(program) != ghidart.target.DartTarget.ARM64) return null;
    var ins = program.getListing().getInstructionAt(site);
    if (ins == null || !"add".equalsIgnoreCase(ins.getMnemonicString()) || ins.getNumOperands() != 3) {
      return null;
    }
    var nullReg = program.getRegister("x22");
    var dst = ins.getRegister(0);
    if (nullReg == null || dst == null || dst.getMinimumByteSize() != 8
        || !nullReg.equals(ins.getRegister(1))) return null;
    var imm = ins.getScalar(2);
    if (imm == null) return null;
    long v = imm.getUnsignedValue();
    if (v == 0x20L) return Boolean.TRUE;
    if (v == 0x30L) return Boolean.FALSE;
    return null;
  }

  private static Evidence fromSlotRecord(Program program, Address slot) {
    var info = DartPoolValues.describeSlotRecord(program, slot);
    if (info == null) {
      return notLiftable(slot, "The read target has no validated L2 object-pool slot record.");
    }
    if (!info.stable()) {
      String reason = switch (info.kind()) {
        case EMPTY -> "EMPTY pool slot; filled at runtime.";
        case NATIVE -> "NATIVE pool slot; runtime callback entry.";
        default -> info.patchable()
            ? "Patchable pool slot (" + info.summary() + "); value may change at runtime."
            : "Pool slot (" + info.summary() + ") is not proved immutable.";
      };
      return notLiftable(slot, reason);
    }
    if (info.isLiftableString()) {
      return new Evidence(slot, info.stringLiteral(),
          "Stable tagged String with file-backed characters; eligible for native literal substitution.",
          STRING_LITERAL, "string", 0L, "DartStringRef");
    }
    if (info.kind() == DartPoolValues.Kind.STRING) {
      String reason = info.stringProblem() != null ? info.stringProblem()
          : "No unique file-backed String payload is linked; the initial object remains available in Dart Records.";
      return notLiftable(slot, reason);
    }
    if (info.isLiftableImmediate()) {
      return new Evidence(slot, "0x" + Long.toHexString(info.immediate()),
          "Stable IMMEDIATE pool constant (" + info.summary() + "); eligible for native constant folding.",
          PRIMITIVE, "immediate", info.immediate(), null);
    }
    if (info.isLiftableToken()) {
      int tag = recordTag(info.kind());
      String typeName = recordTypeName(info.kind());
      return new Evidence(slot, info.decompilerToken(),
          "Stable tagged " + info.kind() + " (" + info.summary() + "); eligible for native CPOOLREF symbol.",
          tag, info.valueSourceKind(), 0L, typeName);
    }
    return notLiftable(slot,
        "Stable slot (" + info.summary() + ") has no concise native constant-pool representation.");
  }

  private static int recordTag(DartPoolValues.Kind kind) {
    return switch (kind) {
      case TYPE_ARGS, TYPE, FUNCTION_TYPE, TYPE_PARAM, RECORD_TYPE, CLASS -> CLASS_REFERENCE;
      case CODE, FUNCTION, CLOSURE -> POINTER_METHOD;
      default -> POINTER_FIELD;
    };
  }

  private static String recordTypeName(DartPoolValues.Kind kind) {
    return switch (kind) {
      case TYPE_ARGS -> "DartTypeArgsRef";
      case TYPE, FUNCTION_TYPE, TYPE_PARAM, RECORD_TYPE -> "DartTypeRef";
      case CLASS -> "DartClassRef";
      case CODE -> "DartCodeRef";
      case FUNCTION -> "DartFuncRef";
      case CLOSURE -> "DartClosureRef";
      case FIELD -> "DartFieldRef";
      case SYMBOL -> "DartSymbolRef";
      case MINT -> "DartMintRef";
      case DOUBLE -> "DartDoubleRef";
      case IMMUTABLE_LIST -> "DartListRef";
      case ARRAY -> "DartArrayRef";
      case CONST_MAP -> "DartMapRef";
      case CONST_SET -> "DartSetRef";
      case TYPED_DATA -> "DartTypedDataRef";
      case TYPED_DATA_VIEW -> "DartTypedDataViewRef";
      case RECORD -> "DartRecordRef";
      case LIBRARY_PREFIX -> "DartLibraryPrefixRef";
      case CONST_INSTANCE -> "DartConstRef";
      default -> "DartTagged64";
    };
  }

  private static Evidence exportedString(Program program, Address slot) {
    String value = ghidart.importer.B4aFacts.exportedString(program, slot, true);
    if (value == null) return notLiftable(slot, "No stable exported String for this slot.");
    String problem = DartPoolValues.stringLiteralProblem(value);
    return problem == null
        ? new Evidence(slot, value, "Stable tagged String from the matching b4a export.",
            STRING_LITERAL, "string", 0L, "DartStringRef")
        : notLiftable(slot, problem);
  }

  private static Evidence notLiftable(Address slot, String explanation) {
    return new Evidence(slot, null, explanation, -1, null, 0L, null);
  }

  private static boolean validTag(long tag) {
    return tag == PRIMITIVE || tag == STRING_LITERAL || tag == CLASS_REFERENCE
        || tag == POINTER_METHOD || tag == POINTER_FIELD;
  }

  @Override
  public Record getRecord(long[] references) {
    // RuleTransformCpool appends the record tag after its first lookup. Native
    // type propagation can query again using that decorated reference.
    if (references.length != 1
        && !(references.length == 2 && validTag(references[1]))) {
      throw new IllegalStateException("Invalid Dart constant reference: "
          + java.util.Arrays.toString(references));
    }
    long key = references[0];
    if ((key & BOOL_CONST_FLAG) != 0) {
      var record = new Record();
      record.tag = POINTER_FIELD;
      // Dart Bool singletons are tagged heap objects (bit 4 distinguishes
      // False=NULL+0x30 from True=NULL+0x20). Use explicit object names rather
      // than C true/false so bit-4 tests (`>> 4 & 1`) and `^ 0x10` flips never
      // contradict C boolean integer semantics (1/0).
      record.token = key == BOOL_TRUE_KEY ? "DartTrue" : "DartFalse";
      record.type = dartRefType("DartBoolRef");
      return record;
    }
    boolean floatLoad = (key & FLOAT_LOAD) != 0;
    long rawOffset = key & KEY_MASK;
    Evidence ev;
    if ((key & EXPORTED_SLOT) != 0) {
      var start = program.getMemory().getBlock("DartSlots_PP").getStart();
      ev = exportedString(program, start.add(rawOffset));
    } else {
      Address slot = program.getAddressFactory().getAddressSpace("OTHER").getAddress(rawOffset);
      ev = fromSlotRecord(program, slot);
    }
    if (!ev.liftable()) {
      throw new IllegalStateException("Dart pool evidence changed; refresh decompilation");
    }
    var record = new Record();
    record.tag = ev.tag();
    if (ev.tag() == STRING_LITERAL) {
      record.setUTF8Data(ev.value());
      record.type = dartRefType("DartStringRef");
    } else if (ev.tag() == PRIMITIVE) {
      record.value = ev.immediate();
      record.token = ev.value();
      record.type = floatLoad ? DoubleDataType.dataType : UnsignedLongLongDataType.dataType;
    } else {
      record.token = ev.value();
      record.type = dartRefType(ev.typeName() != null ? ev.typeName() : "DartTagged64");
    }
    return record;
  }

  private static DataType dartRefType(String name) {
    return new TypedefDataType(new CategoryPath("/Dart"), name, QWordDataType.dataType);
  }
}
