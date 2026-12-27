package uniffi.scaas_sdk;

/**
 * Whom a deposit pays.
 */
public sealed interface AnonPayee {
  
    /**
     * a payment request got off chain: ZAP-0055's or PQP-0092's named fields as JSON text
     */
  record Request(
    java.lang.String request) implements AnonPayee {
    
    
    

  }
  
    /**
     * the latest request the UA published for the token (ZAP-0056 "Paying by UA alone", PQP-0090), `0x` + 64 hex
     */
  record Published(
    java.lang.String ua) implements AnonPayee {
    
    
    

  }
  

  
}

