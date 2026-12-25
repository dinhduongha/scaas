package uniffi.scaas_sdk;


/**
 * A part of the payment that differs from the invoice, or that could not be compared.
 */

public enum TaxDifference {
    /**
     * another payment reference than the invoice's
     */
  REFERENCE,
    /**
     * another net than the invoice's price
     */
  AMOUNT,
    /**
     * the net was not opened
     */
  AMOUNT_NOT_OPENED,
    /**
     * the class of the landing does not match the invoice under the words of the landing
     */
  CLASS,
  TERMS_NOT_READ,
    /**
     * the tax the seller read is not the invoice's
     */
  TAX;

  
  
  

}


