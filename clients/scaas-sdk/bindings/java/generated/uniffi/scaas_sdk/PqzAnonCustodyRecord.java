package uniffi.scaas_sdk;

/**
 * A record of the `msig` a member attests, by its named fields; its form is its role: 1 a deposit, 2 a payment KEM version, 3 a
 * published request. The `msig`, the family and, of a request, the chain and the token are the call's own.
 */
public sealed interface PqzAnonCustodyRecord {
  
    /**
     * the deposit as its members prepare it, its `group` set: what the building member's wallet made
     */
  record DepositPublic(
    uniffi.scaas_sdk.PqzAnonDepositPublic deposit) implements PqzAnonCustodyRecord {
    
    
    

  }
  
    /**
     * the same of a hidden one
     */
  record DepositHidden(
    uniffi.scaas_sdk.PqzAnonDepositHidden deposit) implements PqzAnonCustodyRecord {
    
    
    

  }
  
  record KemVersion(
    java.lang.Long version, 
    java.lang.String kemPk, 
    java.lang.String kemPkHash) implements PqzAnonCustodyRecord {
    
    
    

  }
  
  record Request(
    java.lang.Integer seq, 
    java.lang.Long kemVersion, 
        /**
         * the record's own word: the key's hash, or zero
         */
    java.lang.String kemPkHash, 
    java.lang.Integer k, 
    java.lang.String aK) implements PqzAnonCustodyRecord {
    
    
    

  }
  

  
}

