package uniffi.scaas_sdk;

/**
 * The line of the token's auditors an entry was made to.
 */
public sealed interface ZetherAuditLine {
  
    /**
     * the token's shared auditor of this epoch
     */
  record Shared(
    java.lang.Long epoch) implements ZetherAuditLine {
    
    
    

  }
  
    /**
     * an entry of the token's auditor list
     */
  record Listed() implements ZetherAuditLine {
    
    
    

  }
  
  

  
}

