package uniffi.scaas_sdk;


/**
 * A note's state (PQP-0117), each shown under its name.
 */

public enum PqzAnonNoteState {
    /**
     * live, its label's exit open
     */
  SPENDABLE,
    /**
     * under `NAMED_ASP`, live and at risk: a verified older root's list includes its label, a newer one omits it or is not held;
     * spend before newer posts push that root out
     */
  SPENDABLE_OLDER_ROOT,
    /**
     * what a full view handle shows of a note the spend handle would show spendable
     */
  WATCHED,
    /**
     * what an incoming view handle shows of a received note: this handle does not report the spend status, so never a balance
     */
  RECEIVED,
    /**
     * its deposit is in the sink: no leaf yet
     */
  PENDING,
    /**
     * its label excluded, or under `NAMED_ASP` in no list of the window, every one held
     */
  EXCLUDED,
    /**
     * under `NAMED_ASP`, no held list has its label and some window root's list is not held
     */
  NO_VERIFIED_WITNESS,
    /**
     * under `CREATOR`, received: revocable by the named depositor until it has left the pool
     */
  REVOCABLE,
    /**
     * another owner's: an own deposit for them, or a change passed to them
     */
  OUTGOING,
    /**
     * a word its line needs was not in this read, or does not read: no balance until it does
     */
  WAITING,
    /**
     * under `CREATOR`, a delivered note whose opening has `β = 0`
     */
  UNPASSED,
    /**
     * a ragequit ended the line; a spend made before it still owes a step
     */
  ENDED;

  
  
  

}


