package uniffi.scaas_sdk;

/**
 * `pqz_anon_post_asp_root`: the ASP's next root on this token's pool.
 */
public class PqzAnonPostAspRoot {
    /**
     * the pool's `aspUA`: a UA's key, or an `msig`
     */
    private KeyRef key;
    private java.lang.String chain;
    private java.lang.String token;
    /**
     * `0x` + 128 hex
     */
    private java.lang.String root;
    private java.lang.String batch;
    private long validUntilBlock;

    public PqzAnonPostAspRoot(
        KeyRef key, 
        java.lang.String chain, 
        java.lang.String token, 
        java.lang.String root, 
        java.lang.String batch, 
        long validUntilBlock
    ) {
        
        this.key = key;
        
        this.chain = chain;
        
        this.token = token;
        
        this.root = root;
        
        this.batch = batch;
        
        this.validUntilBlock = validUntilBlock;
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
    
    public java.lang.String root() {
        return this.root;
    }
    
    public java.lang.String batch() {
        return this.batch;
    }
    
    public long validUntilBlock() {
        return this.validUntilBlock;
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
    public void setRoot(java.lang.String root) {
        this.root = root;
    }
    public void setBatch(java.lang.String batch) {
        this.batch = batch;
    }
    public void setValidUntilBlock(long validUntilBlock) {
        this.validUntilBlock = validUntilBlock;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof PqzAnonPostAspRoot) {
            PqzAnonPostAspRoot t = (PqzAnonPostAspRoot) other;
            return (
              java.util.Objects.equals(key, t.key) && 
              
              java.util.Objects.equals(chain, t.chain) && 
              
              java.util.Objects.equals(token, t.token) && 
              
              java.util.Objects.equals(root, t.root) && 
              
              java.util.Objects.equals(batch, t.batch) && 
              
              validUntilBlock == t.validUntilBlock
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(key);
        result = 31 * result + java.util.Objects.hashCode(chain);
        result = 31 * result + java.util.Objects.hashCode(token);
        result = 31 * result + java.util.Objects.hashCode(root);
        result = 31 * result + java.util.Objects.hashCode(batch);
        result = 31 * result + java.lang.Long.hashCode(validUntilBlock);
        return result;
    }

    
    
    

}


