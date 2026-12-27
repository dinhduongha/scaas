package uniffi.scaas_sdk;


/**
 * A note's state (ZAP-0078 "Note states", the scanning row of ZAP-0077), each shown under its name.
 */

public enum ZetherAnonNoteState {
    /**
     * live, its label's exit open
     */
  SPENDABLE,
    /**
     * under `NAMED_ASP`, live and at risk: a verified older root's list includes its label, a newer one omits it or is not
     * held; spend before newer posts push that root out (ZAP-0026)
     */
  SPENDABLE_OLDER_ROOT,
    /**
     * what a full view handle shows of a note the spend handle would show spendable
     */
  WATCHED,
    /**
     * what an incoming view handle shows of a received note: it does not report the spend status, so never a balance
     */
  RECEIVED,
    /**
     * its label excluded (`CHAIN_DERIVED`), or in no list of the window, every one held (`NAMED_ASP`): the exit is the ragequit (ZAP-0026)
     */
  EXCLUDED,
    /**
     * under `NAMED_ASP`, no held list rebuilds a root of the ring for its label (ZAP-0026; Task 8's lists)
     */
  NO_VERIFIED_WITNESS,
    /**
     * under `CREATOR`, received: revocable by the label's depositor until withdrawn (ZAP-0033)
     */
  REVOCABLE,
    /**
     * received under `LINEAGE`, its label excluded (ZAP-0046) or the tree full (ZAP-0069): the ragequit pays the
     * depositor's line, the cooperative exit
     */
  LOCKED_FOR_ANOTHER_OWNER,
    /**
     * a deposit for another owner (ZAP-0053 "An outgoing deposit")
     */
  OUTGOING,
    /**
     * a group UA's deposit this seed neither rebuilds nor holds a record of: never counted (ZAP-0053)
     */
  UNATTRIBUTED,
    /**
     * own or outgoing, undetermined: the handle lacks the value for the leaf comparison (ZAP-0053)
     */
  UNDETERMINED,
    /**
     * under `CREATOR`, the successor of a spend whose change took another seed's `ρ′_free` (ZAP-0053 (2))
     */
  NOT_FOLLOWED,
    /**
     * its nullifier not yet compared with every spend record from its floor, or the change of the line's last spend not
     * yet settled (ZAP-0078's Change of 2026-12-22; L3 Task 22's `waiting`), or the record of its spend does not read (the
     * Change of 2026-12-27: one name for each); no live value is shown
     */
  WAITING,
    /**
     * under `CREATOR`, a delivered note whose leaf carries `passed = 0` (ZAP-0033)
     */
  UNPASSED;

  
  
  

}


