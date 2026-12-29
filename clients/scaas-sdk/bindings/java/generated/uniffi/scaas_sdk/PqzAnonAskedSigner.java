package uniffi.scaas_sdk;

/**
 * A signer the submitter will ask, with the limits its operator gave (VS-0004).
 */
public class PqzAnonAskedSigner {
    /**
     * `0x` + 64 hex
     */
    private java.lang.String ua;
    private long requestMaxSecs;
    private long validMaxSecs;

    public PqzAnonAskedSigner(
        java.lang.String ua, 
        long requestMaxSecs, 
        long validMaxSecs
    ) {
        
        this.ua = ua;
        
        this.requestMaxSecs = requestMaxSecs;
        
        this.validMaxSecs = validMaxSecs;
    }
    
    public java.lang.String ua() {
        return this.ua;
    }
    
    public long requestMaxSecs() {
        return this.requestMaxSecs;
    }
    
    public long validMaxSecs() {
        return this.validMaxSecs;
    }
    public void setUa(java.lang.String ua) {
        this.ua = ua;
    }
    public void setRequestMaxSecs(long requestMaxSecs) {
        this.requestMaxSecs = requestMaxSecs;
    }
    public void setValidMaxSecs(long validMaxSecs) {
        this.validMaxSecs = validMaxSecs;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof PqzAnonAskedSigner) {
            PqzAnonAskedSigner t = (PqzAnonAskedSigner) other;
            return (
              java.util.Objects.equals(ua, t.ua) && 
              
              requestMaxSecs == t.requestMaxSecs && 
              
              validMaxSecs == t.validMaxSecs
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(ua);
        result = 31 * result + java.lang.Long.hashCode(requestMaxSecs);
        result = 31 * result + java.lang.Long.hashCode(validMaxSecs);
        return result;
    }

    
    
    

}


