package uniffi.scaas_sdk;

/**
 * A spend's auditor link.
 */
public sealed interface ZetherAnonAuditLink {
  
    /**
     * the spend's deposit, `0x` + 64 hex
     */
  record Label(
    java.lang.String label) implements ZetherAnonAuditLink {
    
    
    

  }
  
    /**
     * a link to none of the pool's labels
     */
  record Unlisted() implements ZetherAnonAuditLink {
    
    
    

  }
  
  
    /**
     * the spend carries no link
     */
  record Absent() implements ZetherAnonAuditLink {
    
    
    

  }
  
  
    /**
     * as [`ZetherAnonAuditAmount::Refused`]
     */
  record Refused() implements ZetherAnonAuditLink {
    
    
    

  }
  
  

  
}

