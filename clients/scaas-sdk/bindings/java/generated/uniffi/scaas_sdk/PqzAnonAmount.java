package uniffi.scaas_sdk;

/**
 * A pool amount (PQP-0117 "Display states"), the smallest unit, decimal: known; `unknown`, never to be counted; or
 * `unverified`, a hidden amount read on a line of unknown value.
 */
public sealed interface PqzAnonAmount {
  
  record Value(
    java.lang.String amount) implements PqzAnonAmount {
    
    
    

  }
  
  record Unknown() implements PqzAnonAmount {
    
    
    

  }
  
  
  record Unverified(
    java.lang.String amount) implements PqzAnonAmount {
    
    
    

  }
  

  
}

