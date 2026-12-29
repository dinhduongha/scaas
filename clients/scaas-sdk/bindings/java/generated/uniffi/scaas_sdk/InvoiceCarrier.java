package uniffi.scaas_sdk;

/**
 * How an invoice reached this device.
 */
public sealed interface InvoiceCarrier {
  
    /**
     * what was scanned or pasted: a `scaas:` URI of either form, or a `.scaasqr` file's lines
     */
  record Text(
    java.lang.String text) implements InvoiceCarrier {
    
    
    

  }
  
    /**
     * a `.scaasqr` file's text, in which a readable URI is no line
     */
  record File(
    java.lang.String text) implements InvoiceCarrier {
    
    
    

  }
  
    /**
     * a chat's payment request: its parts' bytes, `0x` hex, as the chat core hands them
     */
  record Chat(
    java.util.List<java.lang.String> parts) implements InvoiceCarrier {
    
    
    

  }
  

  
}

