package uniffi.scaas_sdk;

/**
 * A spend's auditor link (PQP-0036). Of the three unread cases none is a zero, and the key was not used in any of them.
 */
public sealed interface PqzAnonAuditLink {
  
    /**
     * the deposit the spend is of
     */
  record Deposit(
    java.lang.Long depositNo) implements PqzAnonAuditLink {
    
    
    

  }
  
    /**
     * the spend has no link
     */
  record Absent() implements PqzAnonAuditLink {
    
    
    

  }
  
  
    /**
     * owed, not landed
     */
  record Pending() implements PqzAnonAuditLink {
    
    
    

  }
  
  
    /**
     * as [`PqzAnonAuditAmount::NotThisKey`]
     */
  record NotThisKey() implements PqzAnonAuditLink {
    
    
    

  }
  
  
    /**
     * unread: no node of the list serves the link's transaction. No misconduct: another node may
     */
  record HistoryUnavailable() implements PqzAnonAuditLink {
    
    
    

  }
  
  
    /**
     * unread: the evidence is not shown to be the landed transaction's own. No misconduct: another source may serve it
     */
  record Mismatched() implements PqzAnonAuditLink {
    
    
    

  }
  
  
    /**
     * unread: the landed transaction's own proof does not verify over current state
     */
  record LandedProofRefused() implements PqzAnonAuditLink {
    
    
    

  }
  
  
    /**
     * on a `PRECOMPILE` token: the words are this auditor's, and the ciphertext does not open to a deposit number
     */
  record Refused() implements PqzAnonAuditLink {
    
    
    

  }
  
  

  
}

