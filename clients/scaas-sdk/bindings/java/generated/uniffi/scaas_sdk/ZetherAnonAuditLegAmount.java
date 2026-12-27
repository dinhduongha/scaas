package uniffi.scaas_sdk;

/**
 * A leg's amount, as `ZetherAnonAuditAmount` without the legs.
 */
public sealed interface ZetherAnonAuditLegAmount {
  
    /**
     * public on chain
     */
  record Public(
    java.lang.String amount) implements ZetherAnonAuditLegAmount {
    
    
    

  }
  
    /**
     * the auditor's copy, a genuine 0 too
     */
  record Value(
    java.lang.String amount) implements ZetherAnonAuditLegAmount {
    
    
    

  }
  
    /**
     * the record has no copy for an auditor (never a 0)
     */
  record Absent() implements ZetherAnonAuditLegAmount {
    
    
    

  }
  
  
    /**
     * a copy above the device's bound
     */
  record AboveBound() implements ZetherAnonAuditLegAmount {
    
    
    

  }
  
  
    /**
     * not this auditor's record, or one whose words do not hold together: the reason is not told
     */
  record Refused() implements ZetherAnonAuditLegAmount {
    
    
    

  }
  
  

  
}

