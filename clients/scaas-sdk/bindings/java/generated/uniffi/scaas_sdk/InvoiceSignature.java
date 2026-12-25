package uniffi.scaas_sdk;


/**
 * What the check of an invoice's signature said (the payment request format's own check, by the seller's UA).
 */

public enum InvoiceSignature {
    /**
     * the payee signed these fields
     */
  VALID,
    /**
     * no signature, or one of a signer this wallet cannot check
     */
  UNSIGNED,
    /**
     * a signature that is wrong or another's
     */
  INVALID;

  
  
  

}


