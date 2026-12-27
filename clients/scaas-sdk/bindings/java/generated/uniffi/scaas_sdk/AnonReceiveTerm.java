package uniffi.scaas_sdk;

/**
 * What the user confirms before anything is signed or given out (ZAP-0075).
 */
public sealed interface AnonReceiveTerm {
  
    /**
     * the version receives for these tokens alone, every pair named
     */
  record Dedicated(
    java.lang.Long version, 
    java.util.List<uniffi.scaas_sdk.AnonDedication> tokens) implements AnonReceiveTerm {
    
    
    

  }
  
    /**
     * the request names no key: a payment made on it can be undeliverable
     */
  record KeyUnnamed() implements AnonReceiveTerm {
    
    
    

  }
  
  
    /**
     * anyone may land the signed request once it left this wallet
     */
  record AnyoneMayLand() implements AnonReceiveTerm {
    
    
    

  }
  
  
    /**
     * payers by UA use this until a new request lands (ARCH-POS-0031)
     */
  record Notice(
    uniffi.scaas_sdk.AnonPaymentNotice v1) implements AnonReceiveTerm {
    
    
    

  }
  

  
}

