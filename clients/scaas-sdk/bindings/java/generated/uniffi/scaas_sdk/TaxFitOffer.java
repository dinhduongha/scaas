package uniffi.scaas_sdk;


/**
 * Something that fits this chain where the payment asked for does not.
 */

public enum TaxFitOffer {
    /**
     * the same payment without a hidden fee: sent by the buyer itself, or relayed for a public fee
     */
  WITHOUT_HIDDEN_FEE,
    /**
     * the same payment without its envelopes
     */
  WITHOUT_ENVELOPE,
    /**
     * the same payment without its sealed reference
     */
  WITHOUT_REFERENCE;

  
  
  

}


