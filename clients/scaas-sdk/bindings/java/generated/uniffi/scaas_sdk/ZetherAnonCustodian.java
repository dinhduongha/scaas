package uniffi.scaas_sdk;


/**
 * Who a verified role lets do what, as its display states it.
 */

public enum ZetherAnonCustodian {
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
     * no one yet: the record is no deposit
     */
  NOBODY;

  
  
  

}


