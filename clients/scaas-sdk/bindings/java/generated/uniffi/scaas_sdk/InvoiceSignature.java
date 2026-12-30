package uniffi.scaas_sdk;


/**
 * What a carrier holds in the place of the payee's signature: bytes there or not, never whether they are good.
 */

public enum InvoiceSignature {
  ABSENT,
    /**
     * in the invoice's `signed`, for the invoice's check
     */
  PRESENT,
    /**
     * one this SDK has no check for (a group's, or a key whose UA under no kind is the payee): not in `signed`, so whoever goes on treats the invoice as
     * one that is not signed
     */
  UNCHECKABLE;

  
  
  

}


