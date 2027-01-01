package uniffi.scaas_sdk;

/**
 * What the signer of a handed request is shown before it signs (PQP-0172): all of it is this SDK's own reading of the checked handoff and
 * of the chain, none of it a word of whoever handed it. The signing call takes it back as it was shown.
 */
public class PqzAnonRequestReview {
    /**
     * every field of the request that would be signed, as JSON by its name: the class, the entry with its arguments and its last block, the
     * chain and the token, the UA that signs (`subject`), the verifier and its epoch, the times, the request's id and the hashes of its
     * statement and proof, a payout's relayer and recipient, and whether it links the recipient to the payout
     */
    private java.lang.String terms;
    /**
     * what the verifier asked learns from the request, and who sends it there
     */
    private java.lang.String learns;
    /**
     * the times this wallet set at its own head
     */
    private long expiresAt;
    private long verdictValidUntil;
    /**
     * the handoff it was read from, whole
     */
    private java.lang.String handoffHash;

    public PqzAnonRequestReview(
        java.lang.String terms, 
        java.lang.String learns, 
        long expiresAt, 
        long verdictValidUntil, 
        java.lang.String handoffHash
    ) {
        
        this.terms = terms;
        
        this.learns = learns;
        
        this.expiresAt = expiresAt;
        
        this.verdictValidUntil = verdictValidUntil;
        
        this.handoffHash = handoffHash;
    }
    
    public java.lang.String terms() {
        return this.terms;
    }
    
    public java.lang.String learns() {
        return this.learns;
    }
    
    public long expiresAt() {
        return this.expiresAt;
    }
    
    public long verdictValidUntil() {
        return this.verdictValidUntil;
    }
    
    public java.lang.String handoffHash() {
        return this.handoffHash;
    }
    public void setTerms(java.lang.String terms) {
        this.terms = terms;
    }
    public void setLearns(java.lang.String learns) {
        this.learns = learns;
    }
    public void setExpiresAt(long expiresAt) {
        this.expiresAt = expiresAt;
    }
    public void setVerdictValidUntil(long verdictValidUntil) {
        this.verdictValidUntil = verdictValidUntil;
    }
    public void setHandoffHash(java.lang.String handoffHash) {
        this.handoffHash = handoffHash;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof PqzAnonRequestReview) {
            PqzAnonRequestReview t = (PqzAnonRequestReview) other;
            return (
              java.util.Objects.equals(terms, t.terms) && 
              
              java.util.Objects.equals(learns, t.learns) && 
              
              expiresAt == t.expiresAt && 
              
              verdictValidUntil == t.verdictValidUntil && 
              
              java.util.Objects.equals(handoffHash, t.handoffHash)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(terms);
        result = 31 * result + java.util.Objects.hashCode(learns);
        result = 31 * result + java.lang.Long.hashCode(expiresAt);
        result = 31 * result + java.lang.Long.hashCode(verdictValidUntil);
        result = 31 * result + java.util.Objects.hashCode(handoffHash);
        return result;
    }

    
    
    

}


