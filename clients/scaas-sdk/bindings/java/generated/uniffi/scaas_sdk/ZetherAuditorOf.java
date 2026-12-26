package uniffi.scaas_sdk;

/**
 * Whose auditor a payment names on a token with an auditor list (ABS-0002, ABS-0012): what the assignments resolve for the
 * sender or for the recipient at the build read, or one auditor of the list by its UA. On a token without a list each is the
 * shared auditor. The multi-recipient form takes `Recipient` when its recipients share one auditor, else
 * `AuditorNotAssigned`: [`super::Confidential::zether_payment_auditors`] says which recipients go together.
 */
public sealed interface ZetherAuditorOf {
  
  record Sender() implements ZetherAuditorOf {
    
    
    

  }
  
  
  record Recipient() implements ZetherAuditorOf {
    
    
    

  }
  
  
  record Listed(
    java.lang.String ua) implements ZetherAuditorOf {
    
    
    

  }
  

  
}

