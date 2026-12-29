package uniffi.scaas_sdk;

/**
 * Who a leg pays.
 */
public sealed interface ZetherAuditPaid {
  
    /**
     * the account of the key the leg is stored under
     */
  record Account(
    java.lang.String ua) implements ZetherAuditPaid {
    
    
    

  }
  
    /**
     * the token's pool, by a hidden deposit: its key is no account's
     */
  record Pool() implements ZetherAuditPaid {
    
    
    

  }
  
  

  
}

