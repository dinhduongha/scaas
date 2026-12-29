package uniffi.scaas_sdk;

/**
 * One place's result (PWR-0015).
 */
public sealed interface PublicWrapResult {
  
    /**
     * there before this call, or made meanwhile by another sender
     */
  record Exists(
    java.lang.String address) implements PublicWrapResult {
    
    
    

  }
  
    /**
     * made by this call: its receipt's `TokenCreated` and the read after it agree
     */
  record Created(
    java.lang.String address) implements PublicWrapResult {
    
    
    

  }
  
  record NotPossible(
    uniffi.scaas_sdk.NotPossible reason) implements PublicWrapResult {
    
    
    

  }
  
  record NotNow(
    uniffi.scaas_sdk.NotNow reason) implements PublicWrapResult {
    
    
    

  }
  

  
}

