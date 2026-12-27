package uniffi.scaas_sdk;

/**
 * The five fields the submitter attaches to its job, with the job's name.
 */
public class PqzAnonRequestAuth {
    private java.lang.String verifier;
    private int pqzVerifierEpoch;
    private long verdictValidUntil;
    private long expiresAt;
    /**
     * a `UASig` as JSON
     */
    private java.lang.String requestSig;
    private java.lang.String origin;

    public PqzAnonRequestAuth(
        java.lang.String verifier, 
        int pqzVerifierEpoch, 
        long verdictValidUntil, 
        long expiresAt, 
        java.lang.String requestSig, 
        java.lang.String origin
    ) {
        
        this.verifier = verifier;
        
        this.pqzVerifierEpoch = pqzVerifierEpoch;
        
        this.verdictValidUntil = verdictValidUntil;
        
        this.expiresAt = expiresAt;
        
        this.requestSig = requestSig;
        
        this.origin = origin;
    }
    
    public java.lang.String verifier() {
        return this.verifier;
    }
    
    public int pqzVerifierEpoch() {
        return this.pqzVerifierEpoch;
    }
    
    public long verdictValidUntil() {
        return this.verdictValidUntil;
    }
    
    public long expiresAt() {
        return this.expiresAt;
    }
    
    public java.lang.String requestSig() {
        return this.requestSig;
    }
    
    public java.lang.String origin() {
        return this.origin;
    }
    public void setVerifier(java.lang.String verifier) {
        this.verifier = verifier;
    }
    public void setPqzVerifierEpoch(int pqzVerifierEpoch) {
        this.pqzVerifierEpoch = pqzVerifierEpoch;
    }
    public void setVerdictValidUntil(long verdictValidUntil) {
        this.verdictValidUntil = verdictValidUntil;
    }
    public void setExpiresAt(long expiresAt) {
        this.expiresAt = expiresAt;
    }
    public void setRequestSig(java.lang.String requestSig) {
        this.requestSig = requestSig;
    }
    public void setOrigin(java.lang.String origin) {
        this.origin = origin;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof PqzAnonRequestAuth) {
            PqzAnonRequestAuth t = (PqzAnonRequestAuth) other;
            return (
              java.util.Objects.equals(verifier, t.verifier) && 
              
              pqzVerifierEpoch == t.pqzVerifierEpoch && 
              
              verdictValidUntil == t.verdictValidUntil && 
              
              expiresAt == t.expiresAt && 
              
              java.util.Objects.equals(requestSig, t.requestSig) && 
              
              java.util.Objects.equals(origin, t.origin)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(verifier);
        result = 31 * result + java.lang.Integer.hashCode(pqzVerifierEpoch);
        result = 31 * result + java.lang.Long.hashCode(verdictValidUntil);
        result = 31 * result + java.lang.Long.hashCode(expiresAt);
        result = 31 * result + java.util.Objects.hashCode(requestSig);
        result = 31 * result + java.util.Objects.hashCode(origin);
        return result;
    }

    
    
    

}


