package uniffi.scaas_sdk;

/**
 * Who a leg pays.
 */
public sealed interface PqzAuditPaid {
  
  record Account(
    java.lang.String ua) implements PqzAuditPaid {
    
    
    

  }
  
    /**
     * the token's pool, by a hidden deposit
     */
  record Pool() implements PqzAuditPaid {
    
    
    

  }
  
  

  
}

