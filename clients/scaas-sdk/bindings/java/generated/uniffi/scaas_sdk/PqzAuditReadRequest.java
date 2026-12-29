package uniffi.scaas_sdk;

/**
 * One balance entry for its auditor to read, by its place alone.
 */
public class PqzAuditReadRequest {
    /**
     * the auditor's UA key (`KeyRef::Ua`)
     */
    private KeyRef auditor;
    private java.lang.String chain;
    private java.lang.String token;
    /**
     * the account that made the entry, and its send counter then
     */
    private java.lang.String fromUa;
    private long sendCounter;
    /**
     * the caller's word that the auditor accepts the exposure of its key of `token`, a token with its own key and no opening: the
     * token's verifier can recover that key, and whoever holds it reads every amount the auditor reads in that token. It accepts
     * nothing on another token
     */
    private boolean acceptTokenKeyExposure;

    public PqzAuditReadRequest(
        KeyRef auditor, 
        java.lang.String chain, 
        java.lang.String token, 
        java.lang.String fromUa, 
        long sendCounter, 
        boolean acceptTokenKeyExposure
    ) {
        
        this.auditor = auditor;
        
        this.chain = chain;
        
        this.token = token;
        
        this.fromUa = fromUa;
        
        this.sendCounter = sendCounter;
        
        this.acceptTokenKeyExposure = acceptTokenKeyExposure;
    }
    
    public KeyRef auditor() {
        return this.auditor;
    }
    
    public java.lang.String chain() {
        return this.chain;
    }
    
    public java.lang.String token() {
        return this.token;
    }
    
    public java.lang.String fromUa() {
        return this.fromUa;
    }
    
    public long sendCounter() {
        return this.sendCounter;
    }
    
    public boolean acceptTokenKeyExposure() {
        return this.acceptTokenKeyExposure;
    }
    public void setAuditor(KeyRef auditor) {
        this.auditor = auditor;
    }
    public void setChain(java.lang.String chain) {
        this.chain = chain;
    }
    public void setToken(java.lang.String token) {
        this.token = token;
    }
    public void setFromUa(java.lang.String fromUa) {
        this.fromUa = fromUa;
    }
    public void setSendCounter(long sendCounter) {
        this.sendCounter = sendCounter;
    }
    public void setAcceptTokenKeyExposure(boolean acceptTokenKeyExposure) {
        this.acceptTokenKeyExposure = acceptTokenKeyExposure;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof PqzAuditReadRequest) {
            PqzAuditReadRequest t = (PqzAuditReadRequest) other;
            return (
              java.util.Objects.equals(auditor, t.auditor) && 
              
              java.util.Objects.equals(chain, t.chain) && 
              
              java.util.Objects.equals(token, t.token) && 
              
              java.util.Objects.equals(fromUa, t.fromUa) && 
              
              sendCounter == t.sendCounter && 
              
              acceptTokenKeyExposure == t.acceptTokenKeyExposure
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(auditor);
        result = 31 * result + java.util.Objects.hashCode(chain);
        result = 31 * result + java.util.Objects.hashCode(token);
        result = 31 * result + java.util.Objects.hashCode(fromUa);
        result = 31 * result + java.lang.Long.hashCode(sendCounter);
        result = 31 * result + java.lang.Boolean.hashCode(acceptTokenKeyExposure);
        return result;
    }

    
    
    

}


