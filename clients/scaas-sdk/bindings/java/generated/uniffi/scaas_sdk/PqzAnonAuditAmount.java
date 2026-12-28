package uniffi.scaas_sdk;

/**
 * An amount as the auditor sees it, the smallest unit, decimal.
 */
public sealed interface PqzAnonAuditAmount {
  
    /**
     * public on chain
     */
  record Public(
    java.lang.String amount) implements PqzAnonAuditAmount {
    
    
    

  }
  
    /**
     * the auditor's copy, a genuine 0 too
     */
  record Value(
    java.lang.String amount) implements PqzAnonAuditAmount {
    
    
    

  }
  
    /**
     * the record has no copy for an auditor
     */
  record Absent() implements PqzAnonAuditAmount {
    
    
    

  }
  
  
    /**
     * a withdraw's first step, not paid yet: its amount is in no ciphertext so far
     */
  record Pending() implements PqzAnonAuditAmount {
    
    
    

  }
  
  
    /**
     * another epoch's auditor's, or under a key of this UA that is not this wallet's; also a key that no source gave yet, which the
     * next audit asks for again
     */
  record NotThisKey() implements PqzAnonAuditAmount {
    
    
    

  }
  
  
    /**
     * this SDK has no read of it: a hidden payout on an `OFFCHAIN` token, or a taxed one on any
     */
  record NoRead() implements PqzAnonAuditAmount {
    
    
    

  }
  
  
    /**
     * this auditor's by its words, and the copy does not open to an amount, or its blob does not parse
     */
  record Refused() implements PqzAnonAuditAmount {
    
    
    

  }
  
  

  
}

