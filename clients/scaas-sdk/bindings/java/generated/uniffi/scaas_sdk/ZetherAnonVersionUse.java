package uniffi.scaas_sdk;

/**
 * What a listed version is for this wallet.
 */
public sealed interface ZetherAnonVersionUse {
  
    /**
     * to this token of the chain; `point` the block its key landed at (absent when the logs are not served) and `earlier`
     * the shared versions listed before it, under which the token may have received: display data alone
     */
  record Dedicated(
    java.lang.String token, 
    java.lang.Long point, 
    long[] earlier) implements ZetherAnonVersionUse {
    
    
    

  }
  
    /**
     * to a token of another chain alone
     */
  record DedicatedElsewhere() implements ZetherAnonVersionUse {
    
    
    

  }
  
  
    /**
     * every token no dedication names
     */
  record Shared() implements ZetherAnonVersionUse {
    
    
    

  }
  
  
    /**
     * not confirmed here
     */
  record Unconfirmed() implements ZetherAnonVersionUse {
    
    
    

  }
  
  

  
}

