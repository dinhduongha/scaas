package uniffi.scaas_sdk;

/**
 * Why a place has no public wrap (PWR-0015's `not_possible`). No reason is cached: a release, a chain upgrade or the
 * underlying's later `decimals()` may cure it.
 */
public sealed interface NotPossible {
  
  record Decimals() implements NotPossible {
    
    
    

  }
  
  
  record NoRelease() implements NotPossible {
    
    
    

  }
  
  
  record NoHook() implements NotPossible {
    
    
    

  }
  
  
  record NoPrecompile() implements NotPossible {
    
    
    

  }
  
  
  record NoPool() implements NotPossible {
    
    
    

  }
  
  
  record NoKeyKind() implements NotPossible {
    
    
    

  }
  
  
  record NotPqzl() implements NotPossible {
    
    
    

  }
  
  
    /**
     * a refusal of the underlying by the release, by its error's name
     */
  record UnderlyingRefused(
    java.lang.String error) implements NotPossible {
    
    
    

  }
  

  
}

