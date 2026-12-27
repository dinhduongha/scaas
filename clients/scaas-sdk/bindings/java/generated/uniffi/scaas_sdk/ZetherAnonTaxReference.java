package uniffi.scaas_sdk;

/**
 * A sent envelope, opened again by its payer.
 */
public sealed interface ZetherAnonTaxReference {
  
    /**
     * the payment has none
     */
  record NoEnvelope() implements ZetherAnonTaxReference {
    
    
    

  }
  
  
    /**
     * it does not open again: its recipient's key of that version was not read, or is another
     */
  record Unavailable() implements ZetherAnonTaxReference {
    
    
    

  }
  
  
  record Opened(
    uniffi.scaas_sdk.InvoiceReference reference) implements ZetherAnonTaxReference {
    
    
    

  }
  

  
}

