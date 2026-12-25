package uniffi.scaas_sdk;


/**
 * Whether the payment carries its reference (`payNo` with its salt) sealed, and to whom.
 */

public enum ZetherTaxSeal {
    /**
     * not carried: the buyer hands `payNo` and the salt to the seller
     */
  HANDED_OVER,
    /**
     * in an envelope to the payee
     */
  PAYEE,
    /**
     * in an envelope to the payee and one to its tax account
     */
  PAYEE_AND_TAX_ACCOUNT;

  
  
  

}


