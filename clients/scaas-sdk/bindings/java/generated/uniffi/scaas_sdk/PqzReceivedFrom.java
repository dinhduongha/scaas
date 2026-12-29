package uniffi.scaas_sdk;

/**
 * Where a received PQZ credit came from.
 */
public sealed interface PqzReceivedFrom {
  
    /**
     * the shields and wrap-shields of one block: `total` records, `payers` the first of them; more payers where it is above
     * their number
     */
  record Shield(
    java.util.List<uniffi.scaas_sdk.PqzShieldPayer> payers, 
    java.lang.Integer total) implements PqzReceivedFrom {
    
    
    

  }
  
    /**
     * a transfer: the sender and its counter, and the leg of it that is this UA's
     */
  record Transfer(
    java.lang.String entryRef, 
    java.lang.String fromUa, 
    java.lang.Long sendCounter, 
    java.lang.Integer leg, 
    uniffi.scaas_sdk.PqzReceivedTax tax) implements PqzReceivedFrom {
    
    
    

  }
  
    /**
     * a payout of the pool, by its spend's nullifier, `0x` + 128 hex
     */
  record Pool(
    java.lang.String entryRef, 
    java.lang.String nullifier, 
    uniffi.scaas_sdk.PqzReceivedTax tax) implements PqzReceivedFrom {
    
    
    

  }
  
    /**
     * the blob of the slot names no payment to this UA: told, never guessed
     */
  record Unresolved(
    java.lang.String blob) implements PqzReceivedFrom {
    
    
    

  }
  

  
}

