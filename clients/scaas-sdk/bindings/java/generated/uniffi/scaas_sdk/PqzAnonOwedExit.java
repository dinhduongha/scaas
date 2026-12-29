package uniffi.scaas_sdk;


/**
 * A way out of a fee below every quote (PQP-0093), each only on the person's word.
 */

public enum PqzAnonOwedExit {
    /**
     * [`PqzAnonOwedBy::Anyone`], sent from the recipient's own account
     */
  RECIPIENTS_ACCOUNT,
    /**
     * [`PqzAnonOwedBy::Anyone`], sent from an account the person names
     */
  NAMED_ACCOUNT,
    /**
     * [`PqzAnonOwedBy::Own`]
     */
  NAMED_RELAYER,
    /**
     * a later quote
     */
  WAIT;

  
  
  

}


