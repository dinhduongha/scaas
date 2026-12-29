package uniffi.scaas_sdk;

/**
 * Who sends the first spend.
 */
public sealed interface PqzAnonCarrier {
  
    /**
     * one of [`Confidential::pqz_anon_withdraw_relayers`], its fees as shown or the caller's own
     */
  record Relayer(
    uniffi.scaas_sdk.PqzAnonRelayer relayer) implements PqzAnonCarrier {
    
    
    

  }
  
    /**
     * the user's own account at fee 0: the chain then ties it to the withdrawal. `linked`: the person was shown that and chose it
     */
  record Own(
    java.lang.String account, 
    java.lang.Boolean linked, 
    java.lang.String feeB, 
    java.lang.String feeL) implements PqzAnonCarrier {
    
    
    

  }
  

  
}

