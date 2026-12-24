package ghidart.analysis;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.util.StringPropertyMap;
import ghidra.util.exception.DuplicateNameException;
import java.util.ArrayList;

/**
 * Single ownership and revocation contract for ghidart-managed Ghidra artifacts
 * (PRE comments, CALL_OVERRIDE_UNCONDITIONAL references, and user property maps).
 *
 * <p>Invariants:
 * <ul>
 *   <li>Only artifacts created and recorded by ghidart are ever modified or revoked.</li>
 *   <li>User-edited comments or references relinquish ownership and are never overwritten.</li>
 *   <li>Pre-existing ANALYSIS overrides created by other analyzers are never claimed.</li>
 *   <li>Re-running analysis with identical evidence is idempotent.</li>
 * </ul>
 */
final class DartOwnedFacts {
  static final String PRE_COMMENTS = "ghidart.preComments.v1";
  static final String CODE_CALL_OVERRIDES = "ghidart.codeCallOverrides.v1";

  private DartOwnedFacts() {}

  static StringPropertyMap stringMap(Program program, String key, boolean create) {
    var manager = program.getUsrPropertyManager();
    var map = manager.getStringPropertyMap(key);
    if (map != null || !create) return map;
    try {
      return manager.createStringPropertyMap(key);
    } catch (DuplicateNameException e) {
      throw new IllegalStateException(e);
    }
  }

  /**
   * Publish an owned PRE comment at {@code site}. Never overwrites a user-edited
   * or third-party comment; if the user edited a previously owned comment,
   * ownership is relinquished.
   */
  static void setPreComment(Program program, Address site, String comment) {
    if (comment == null) return;
    var listing = program.getListing();
    var ownedMap = stringMap(program, PRE_COMMENTS, false);
    String owned = ownedMap == null ? null : ownedMap.getString(site);
    String existing = listing.getComment(CommentType.PRE, site);
    if (existing == null || existing.equals(owned)) {
      if (!comment.equals(existing)) {
        listing.setComment(site, CommentType.PRE, comment);
      }
      stringMap(program, PRE_COMMENTS, true).add(site, comment);
    } else if (owned != null) {
      // User modified the PRE comment; relinquish ownership and never overwrite.
      ownedMap.remove(site);
    }
  }

  /** Revoke an owned PRE comment at {@code site} only if still unchanged. */
  static void clearPreComment(Program program, Address site) {
    var ownedMap = stringMap(program, PRE_COMMENTS, false);
    if (ownedMap == null) return;
    String owned = ownedMap.getString(site);
    if (owned == null) return;
    var listing = program.getListing();
    String existing = listing.getComment(CommentType.PRE, site);
    if (existing != null && existing.equals(owned)) {
      listing.setComment(site, CommentType.PRE, null);
    }
    ownedMap.remove(site);
  }

  /**
   * Revoke all owned PRE comments inside {@code body} whose owned text starts
   * with {@code prefix} (or all owned PRE comments if {@code prefix == null}),
   * leaving user-edited comments and other prefixes untouched.
   */
  static void clearPreCommentsIn(Program program, AddressSetView body, String prefix) {
    var ownedMap = stringMap(program, PRE_COMMENTS, false);
    if (ownedMap == null || body == null || body.isEmpty()) return;
    var sites = new ArrayList<Address>();
    for (var it = ownedMap.getPropertyIterator(body); it.hasNext();) {
      Address site = it.next();
      String owned = ownedMap.getString(site);
      if (owned != null && (prefix == null || owned.startsWith(prefix))) {
        sites.add(site);
      }
    }
    for (Address site : sites) {
      clearPreComment(program, site);
    }
  }

  /**
   * Install or update a ghidart-owned {@code CALL_OVERRIDE_UNCONDITIONAL}
   * reference at {@code site} targeting {@code target}. Preserves user call
   * references and never claims or replaces overrides created by other analyzers.
   */
  static boolean installCallOverride(Program program, Address site, Address target) {
    if (program.getFunctionManager().getFunctionAt(target) == null) return false;
    var refs = program.getReferenceManager();
    var ownedMap = stringMap(program, CODE_CALL_OVERRIDES, false);
    String ownedTarget = ownedMap == null ? null : ownedMap.getString(site);
    for (var existing : refs.getReferencesFrom(site)) {
      if (existing.getSource() == SourceType.USER_DEFINED && existing.getReferenceType().isCall()) {
        return false;
      }
      if (existing.getReferenceType() == RefType.CALL_OVERRIDE_UNCONDITIONAL) {
        if (existing.getToAddress().equals(target)) {
          // Never claim ownership of a pre-existing override created by another analyzer.
          return false;
        }
        // Only replace a CALL_OVERRIDE_UNCONDITIONAL that ghidart itself owns.
        if (existing.getSource() != SourceType.ANALYSIS
            || ownedTarget == null || !ownedTarget.equals(existing.getToAddress().toString())) {
          return false;
        }
        refs.delete(existing);
      }
    }
    refs.addMemoryReference(site, target, RefType.CALL_OVERRIDE_UNCONDITIONAL,
        SourceType.ANALYSIS, -1);
    stringMap(program, CODE_CALL_OVERRIDES, true).add(site, target.toString());
    return true;
  }

  /** Revoke a ghidart-owned {@code CALL_OVERRIDE_UNCONDITIONAL} at {@code site}. */
  static void revokeCallOverride(Program program, Address site) {
    var ownedMap = stringMap(program, CODE_CALL_OVERRIDES, false);
    if (ownedMap == null) return;
    String ownedTarget = ownedMap.getString(site);
    if (ownedTarget == null) return;
    var refs = program.getReferenceManager();
    for (var existing : refs.getReferencesFrom(site)) {
      if (existing.getReferenceType() == RefType.CALL_OVERRIDE_UNCONDITIONAL
          && existing.getSource() == SourceType.ANALYSIS
          && ownedTarget.equals(existing.getToAddress().toString())) {
        refs.delete(existing);
      }
    }
    ownedMap.remove(site);
  }
}
