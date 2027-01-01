package uniffi.scaas_sdk;


/**
 * What a payment with a second auditor is.
 */

public enum ZetherSecondAuditorForm {
    /**
     * from a balance, to one recipient or several
     */
  TRANSFER,
    /**
     * from a balance, with tax
     */
  TAXED,
    /**
     * a hidden payout of the token's pool
     */
  POOL_WITHDRAW,
    /**
     * a taxed payment from the token's pool
     */
  POOL_TAXED;

  
  
  

}


