package uniffi.scaas_sdk;


/**
 * Something that fits this chain where the payment asked for does not; a taxed payment's but for the last.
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
  WITHOUT_REFERENCE,
    /**
     * a Zether payment to the same recipients and decoys by its compact entry (`prepare_zether_transfer_compact`)
     */
  COMPACT;

  
  
  

}


