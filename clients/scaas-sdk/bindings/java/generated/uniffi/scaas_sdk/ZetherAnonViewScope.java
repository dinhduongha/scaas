package uniffi.scaas_sdk;

/**
 * The pool and the key a view-key call names.
 */
public class ZetherAnonViewScope {
    /**
     * the open set: whose pool keys are exported, or beside which an import is kept
     */
    private java.lang.String seed;
    /**
     * the UA, `0x` + 64 hex
     */
    private java.lang.String ua;
    private java.lang.String chain;
    private java.lang.String token;
    private ZetherAnonTier tier;
    /**
     * one payment KEM version's incoming key; none: the shared key, or the full one
     */
    private java.lang.Long version;

    public ZetherAnonViewScope(
        java.lang.String seed, 
        java.lang.String ua, 
        java.lang.String chain, 
        java.lang.String token, 
        ZetherAnonTier tier, 
        java.lang.Long version
    ) {
        
        this.seed = seed;
        
        this.ua = ua;
        
        this.chain = chain;
        
        this.token = token;
        
        this.tier = tier;
        
        this.version = version;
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
    
    public ZetherAnonTier tier() {
        return this.tier;
    }
    
    public java.lang.Long version() {
        return this.version;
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
    public void setTier(ZetherAnonTier tier) {
        this.tier = tier;
    }
    public void setVersion(java.lang.Long version) {
        this.version = version;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof ZetherAnonViewScope) {
            ZetherAnonViewScope t = (ZetherAnonViewScope) other;
            return (
              java.util.Objects.equals(seed, t.seed) && 
              
              java.util.Objects.equals(ua, t.ua) && 
              
              java.util.Objects.equals(chain, t.chain) && 
              
              java.util.Objects.equals(token, t.token) && 
              
              java.util.Objects.equals(tier, t.tier) && 
              
              java.util.Objects.equals(version, t.version)
              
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
        result = 31 * result + java.util.Objects.hashCode(tier);
        result = 31 * result + java.util.Objects.hashCode(version);
        return result;
    }

    
    
    

}


