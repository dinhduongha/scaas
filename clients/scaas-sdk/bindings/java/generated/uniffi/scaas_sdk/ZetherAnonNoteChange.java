package uniffi.scaas_sdk;


/**
 * What happened to a received note of a Zether pool.
 */

public enum ZetherAnonNoteChange {
    /**
     * a delivery opened to a note of this account
     */
  RECEIVED,
    /**
     * its line ended by a ragequit: the depositor's (`CREATOR`), or the cooperative exit
     */
  REVOKED,
    /**
     * its label left the association set, or every held list of the window
     */
  EXCLUDED;

  
  
  

}


