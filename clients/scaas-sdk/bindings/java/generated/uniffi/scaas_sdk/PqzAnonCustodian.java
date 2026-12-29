package uniffi.scaas_sdk;


/**
 * Who a verified role lets do what.
 */

public enum PqzAnonCustodian {
    /**
     * the attested member alone, with its own seed
     */
  MEMBER,
    /**
     * the payee of the deposit
     */
  PAYEE,
    /**
     * the `msig`, by its threshold
     */
  GROUP,
    /**
     * the record is no deposit
     */
  NOBODY;

  
  
  

}


