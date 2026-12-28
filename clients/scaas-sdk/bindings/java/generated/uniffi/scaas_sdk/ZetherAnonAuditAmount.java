package uniffi.scaas_sdk;

/**
 * An amount as the auditor sees it.
 */
public sealed interface ZetherAnonAuditAmount {
  
    /**
     * public on chain: a public deposit's denomination, a public payout or ragequit
     */
  record Public(
    java.lang.String amount) implements ZetherAnonAuditAmount {
    
    
    

  }
  
    /**
     * the auditor's copy, a genuine 0 too
     */
  record Value(
    java.lang.String amount) implements ZetherAnonAuditAmount {
    
    
    

  }
  
    /**
     * the record has no copy for an auditor (never a 0)
     */
  record Absent() implements ZetherAnonAuditAmount {
    
    
    

  }
  
  
    /**
     * a taxed payment's: its legs in order, the net, the tax and with a hidden fee that fee, each to its own account
     */
  record Taxed(
    java.util.List<uniffi.scaas_sdk.ZetherAnonAuditLeg> legs) implements ZetherAnonAuditAmount {
    
    
    

  }
  
    /**
     * a copy above the device's bound
     */
  record AboveBound() implements ZetherAnonAuditAmount {
    
    
    

  }
  
  
    /**
     * not this auditor's record, or one whose words do not hold together: the reason is not told
     */
  record Refused() implements ZetherAnonAuditAmount {
    
    
    

  }
  
  

  
}

