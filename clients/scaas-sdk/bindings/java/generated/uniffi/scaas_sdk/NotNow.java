package uniffi.scaas_sdk;

/**
 * Why a place has no public wrap yet (PWR-0015's `not_now`).
 */
public sealed interface NotNow {
  
    /**
     * a relay-fee send whose simulation at its gas limit did not succeed (the relay-fee send is not built yet)
     */
  record RelayLimit() implements NotNow {
    
    
    

  }
  
  
  record NotYet(
    java.lang.Long publicFrom) implements NotNow {
    
    
    

  }
  
  record Deprecated() implements NotNow {
    
    
    

  }
  
  
  record KindDisabled() implements NotNow {
    
    
    

  }
  
  

  
}

