package uniffi.scaas_sdk;

/**
 * A spend's auditor link (PQP-0036). Of the three unread cases none is a zero, and the key was not used in any of them.
 */
public sealed interface PqzAnonAuditLink {
  
    /**
     * the deposit the spend is of. `replacement`: read from another valid proof than the one the link landed with, one the
     * withdrawer made again (PFS-0031); `false` on a `PRECOMPILE` token, whose link needs none
     */
  record Deposit(
    java.lang.Long depositNo, 
    java.lang.Boolean replacement) implements PqzAnonAuditLink {
    
    
    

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
     * unread, and a report of misconduct (PFS-0031): the proof the link landed with does not verify over current state, for the
     * very statement that `verifier`, the token's at the link's epoch, signed its verdict over
     */
  record LandedProofRefused(
        /**
         * the record's
         */
    java.lang.String proofHash, 
    java.lang.String statementHash, 
    java.lang.String verifier, 
    java.lang.Integer pqzVerifierEpoch, 
        /**
         * the landing transaction and its block
         */
    java.lang.String tx, 
    java.lang.Long block) implements PqzAnonAuditLink {
    
    
    

  }
  
    /**
     * the words are this auditor's and are none a link lands with: on a `PRECOMPILE` token the ciphertext does not open to a deposit
     * number, on an `OFFCHAIN` token the record holds no proof hash (the key was not used)
     */
  record Refused() implements PqzAnonAuditLink {
    
    
    

  }
  
  

  
}

