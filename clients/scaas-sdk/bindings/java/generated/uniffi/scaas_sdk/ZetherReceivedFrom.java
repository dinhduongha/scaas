package uniffi.scaas_sdk;

/**
 * Where a received Zether credit came from.
 */
public sealed interface ZetherReceivedFrom {
  
    /**
     * a shield or wrap-shield, from the public balance or the underlying of `payer`; no key was used for it
     */
  record Shield(
    java.lang.String payer, 
    java.lang.Long block) implements ZetherReceivedFrom {
    
    
    

  }
  
    /**
     * a transfer: the sender and its counter, and the leg of it that is this account's; `tax_class` 0: not taxed
     */
  record Transfer(
    java.lang.String entryRef, 
    java.lang.String fromUa, 
    java.lang.Long sendCounter, 
    java.lang.Integer leg, 
    java.lang.Byte taxClass) implements ZetherReceivedFrom {
    
    
    

  }
  
    /**
     * a payout of the pool, by its spend's nullifier: `kind` 1 of a public amount, 3 of a hidden one, 4 a taxed payment, whose
     * class is `tax_class`; 5 and 6 those two with a second auditor
     */
  record Pool(
    java.lang.String nullifier, 
    java.lang.Byte kind, 
    java.lang.Byte taxClass) implements ZetherReceivedFrom {
    
    
    

  }
  
    /**
     * the account's own deposit back to it
     */
  record Ragequit(
    java.lang.String nullifier, 
    java.lang.Integer depositIndex, 
    java.lang.String label) implements ZetherReceivedFrom {
    
    
    

  }
  
    /**
     * the word names a transfer and a spend (`both`), or neither: told, never guessed
     */
  record Unresolved(
    java.lang.String word, 
    java.lang.Boolean both) implements ZetherReceivedFrom {
    
    
    

  }
  
    /**
     * its words do not hold together, or its amount does not open with this account's key
     */
  record Unopened() implements ZetherReceivedFrom {
    
    
    

  }
  
  

  
}

