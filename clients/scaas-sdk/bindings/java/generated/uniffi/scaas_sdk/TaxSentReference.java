package uniffi.scaas_sdk;

/**
 * The reference of a payment its payer lists again, as its envelope or sealed form still holds it.
 */
public sealed interface TaxSentReference {
  
    /**
     * the payment carries none
     */
  record NoEnvelope() implements TaxSentReference {
    
    
    

  }
  
  
    /**
     * it does not open again: its recipient's key of that version is another now, or is not there. Nothing is known of it
     */
  record Unavailable() implements TaxSentReference {
    
    
    

  }
  
  
  record Opened(
    uniffi.scaas_sdk.InvoiceReference reference) implements TaxSentReference {
    
    
    

  }
  

  
}

