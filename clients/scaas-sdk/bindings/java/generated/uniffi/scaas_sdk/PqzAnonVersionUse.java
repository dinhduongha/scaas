package uniffi.scaas_sdk;

/**
 * What a registered version is for.
 */
public sealed interface PqzAnonVersionUse {
  
    /**
     * to this pool alone; for one of the chain asked about, `point` the block its key landed at (absent when the logs are not
     * served) and `earlier` the shared versions listed before it, under which the token may have received: display data the
     * wallet has and an imported key does not
     */
  record Dedicated(
    java.lang.String chainUid, 
    java.lang.String token, 
    java.lang.Long point, 
    long[] earlier) implements PqzAnonVersionUse {
    
    
    

  }
  
  record Shared() implements PqzAnonVersionUse {
    
    
    

  }
  
  
    /**
     * the key's bytes do not know it: nothing is issued on this chain until a new export
     */
  record Unconfirmed() implements PqzAnonVersionUse {
    
    
    

  }
  
  

  
}

