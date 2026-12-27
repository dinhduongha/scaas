package uniffi.scaas_sdk;

/**
 * What a scan reads: the pool `token` of `chain`, for `ua` on the open seed `seed`.
 */
public class PqzAnonScanRequest {
    private java.lang.String seed;
    /**
     * `0x` + 64 hex
     */
    private java.lang.String ua;
    private java.lang.String chain;
    /**
     * `0x` + 40 hex
     */
    private java.lang.String token;
    /**
     * the UA's key, whose PQZ keys read the amount of an own hidden deposit; none: that amount and what depends on it is
     * `unknown`
     */
    private KeyRef signer;
    /**
     * under `NAMED_ASP`: the posted roots' leaf lists this call hands
     */
    private PqzAnonAspLists asp;

    public PqzAnonScanRequest(
        java.lang.String seed, 
        java.lang.String ua, 
        java.lang.String chain, 
        java.lang.String token, 
        KeyRef signer, 
        PqzAnonAspLists asp
    ) {
        
        this.seed = seed;
        
        this.ua = ua;
        
        this.chain = chain;
        
        this.token = token;
        
        this.signer = signer;
        
        this.asp = asp;
    }
    
    public java.lang.String seed() {
        return this.seed;
    }
    
    public java.lang.String ua() {
        return this.ua;
    }
    
    public java.lang.String chain() {
        return this.chain;
    }
    
    public java.lang.String token() {
        return this.token;
    }
    
    public KeyRef signer() {
        return this.signer;
    }
    
    public PqzAnonAspLists asp() {
        return this.asp;
    }
    public void setSeed(java.lang.String seed) {
        this.seed = seed;
    }
    public void setUa(java.lang.String ua) {
        this.ua = ua;
    }
    public void setChain(java.lang.String chain) {
        this.chain = chain;
    }
    public void setToken(java.lang.String token) {
        this.token = token;
    }
    public void setSigner(KeyRef signer) {
        this.signer = signer;
    }
    public void setAsp(PqzAnonAspLists asp) {
        this.asp = asp;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof PqzAnonScanRequest) {
            PqzAnonScanRequest t = (PqzAnonScanRequest) other;
            return (
              java.util.Objects.equals(seed, t.seed) && 
              
              java.util.Objects.equals(ua, t.ua) && 
              
              java.util.Objects.equals(chain, t.chain) && 
              
              java.util.Objects.equals(token, t.token) && 
              
              java.util.Objects.equals(signer, t.signer) && 
              
              java.util.Objects.equals(asp, t.asp)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(seed);
        result = 31 * result + java.util.Objects.hashCode(ua);
        result = 31 * result + java.util.Objects.hashCode(chain);
        result = 31 * result + java.util.Objects.hashCode(token);
        result = 31 * result + java.util.Objects.hashCode(signer);
        result = 31 * result + java.util.Objects.hashCode(asp);
        return result;
    }

    
    
    

}


