package uniffi.scaas_sdk;

/**
 * The payee's own key, by its family.
 */
public sealed interface InvoiceSigner {
  
    /**
     * the Zether key of an account
     */
  record Zether(
    java.lang.String seed, 
    java.lang.Integer account) implements InvoiceSigner {
    
    
    

  }
  
    /**
     * a PQZ holder's UA key
     */
  record Holder(
    uniffi.scaas_sdk.KeyRef key) implements InvoiceSigner {
    
    
    

  }
  

  
}

