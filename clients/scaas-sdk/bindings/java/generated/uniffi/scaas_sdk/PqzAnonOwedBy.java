package uniffi.scaas_sdk;

/**
 * Who sends what a spend owes.
 */
public sealed interface PqzAnonOwedBy {
  
    /**
     * the next relayer of the list that takes it at its fixed fee and holds no job of it
     */
  record Relayer() implements PqzAnonOwedBy {
    
    
    

  }
  
  
    /**
     * no relayer: whoever has its bytes may send it, from the recipient's own account or one the person names. `linked`: the person
     * was shown what that account's transaction links and chose it; the account is confirmed again at `submit_linked`.
     * `fee_recipient`: whom the fee fixed by the first spend pays, `0x` + 64 hex as confirmed; the proof binds it. None: that fee is 0,
     * else `Argument`
     */
  record Anyone(
    java.lang.Boolean linked, 
    java.lang.String feeRecipient) implements PqzAnonOwedBy {
    
    
    

  }
  
    /**
     * an account the person names, bound as its relayer. `linked`, `fee_recipient`: as above
     */
  record Own(
    java.lang.String account, 
    java.lang.Boolean linked, 
    java.lang.String feeRecipient) implements PqzAnonOwedBy {
    
    
    

  }
  

  
}

