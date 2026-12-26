package uniffi.scaas_sdk;

/**
 * What is paid.
 */
public sealed interface ZetherTaxPay {
  
    /**
     * the caller's own amounts, in shielded units (decimal), in tax class `class`
     */
  record Amounts(
    java.lang.String payee, 
    java.lang.String net, 
    java.lang.String tax, 
    java.lang.Byte _class) implements ZetherTaxPay {
    
    
    

  }
  
    /**
     * a seller's invoice and what the buyer chose of it
     */
  record Invoice(
    uniffi.scaas_sdk.IssuedInvoice invoice, 
    uniffi.scaas_sdk.InvoiceChoice choice) implements ZetherTaxPay {
    
    
    

  }
  

  
}

