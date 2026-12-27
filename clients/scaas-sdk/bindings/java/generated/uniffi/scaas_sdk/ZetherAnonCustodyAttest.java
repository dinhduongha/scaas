package uniffi.scaas_sdk;

/**
 * `zether_anon_custody_attest`.
 */
public class ZetherAnonCustodyAttest {
    /**
     * the open set that built the record
     */
    private java.lang.String seed;
    /**
     * the member's own key: a UA's or a native EVM one, of the same seed
     */
    private KeyRef key;
    private java.lang.String chain;
    private java.lang.String token;
    private java.lang.String msig;
    private ZetherAnonCustodyRecord record;
    /**
     * none: the fields are shown and nothing is signed; else what that answer's `shown` said and the member approved
     */
    private java.lang.String confirmed;

    public ZetherAnonCustodyAttest(
        java.lang.String seed, 
        KeyRef key, 
        java.lang.String chain, 
        java.lang.String token, 
        java.lang.String msig, 
        ZetherAnonCustodyRecord record, 
        java.lang.String confirmed
    ) {
        
        this.seed = seed;
        
        this.key = key;
        
        this.chain = chain;
        
        this.token = token;
        
        this.msig = msig;
        
        this.record = record;
        
        this.confirmed = confirmed;
    }
    
    public java.lang.String seed() {
        return this.seed;
    }
    
    public KeyRef key() {
        return this.key;
    }
    
    public java.lang.String chain() {
        return this.chain;
    }
    
    public java.lang.String token() {
        return this.token;
    }
    
    public java.lang.String msig() {
        return this.msig;
    }
    
    public ZetherAnonCustodyRecord record() {
        return this.record;
    }
    
    public java.lang.String confirmed() {
        return this.confirmed;
    }
    public void setSeed(java.lang.String seed) {
        this.seed = seed;
    }
    public void setKey(KeyRef key) {
        this.key = key;
    }
    public void setChain(java.lang.String chain) {
        this.chain = chain;
    }
    public void setToken(java.lang.String token) {
        this.token = token;
    }
    public void setMsig(java.lang.String msig) {
        this.msig = msig;
    }
    public void setRecord(ZetherAnonCustodyRecord record) {
        this.record = record;
    }
    public void setConfirmed(java.lang.String confirmed) {
        this.confirmed = confirmed;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof ZetherAnonCustodyAttest) {
            ZetherAnonCustodyAttest t = (ZetherAnonCustodyAttest) other;
            return (
              java.util.Objects.equals(seed, t.seed) && 
              
              java.util.Objects.equals(key, t.key) && 
              
              java.util.Objects.equals(chain, t.chain) && 
              
              java.util.Objects.equals(token, t.token) && 
              
              java.util.Objects.equals(msig, t.msig) && 
              
              java.util.Objects.equals(record, t.record) && 
              
              java.util.Objects.equals(confirmed, t.confirmed)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(seed);
        result = 31 * result + java.util.Objects.hashCode(key);
        result = 31 * result + java.util.Objects.hashCode(chain);
        result = 31 * result + java.util.Objects.hashCode(token);
        result = 31 * result + java.util.Objects.hashCode(msig);
        result = 31 * result + java.util.Objects.hashCode(record);
        result = 31 * result + java.util.Objects.hashCode(confirmed);
        return result;
    }

    
    
    

}


