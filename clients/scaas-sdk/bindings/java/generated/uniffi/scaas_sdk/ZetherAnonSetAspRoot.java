package uniffi.scaas_sdk;

/**
 * `zether_anon_set_asp_root`: the ASP's `seq`-th root.
 */
public class ZetherAnonSetAspRoot {
    /**
     * the pool's `aspUA`: a UA's key
     */
    private KeyRef key;
    private java.lang.String chain;
    private java.lang.String token;
    /**
     * `0x` + 64 hex
     */
    private java.lang.String root;
    private long seq;
    /**
     * the user's own native account sends it in place of a gateway, by its address (ZAP-0059 "The own account"): no gateway is
     * asked, and `submit` takes that account's path alone
     */
    private java.lang.String ownAccount;
    private long validUntilBlock;

    public ZetherAnonSetAspRoot(
        KeyRef key, 
        java.lang.String chain, 
        java.lang.String token, 
        java.lang.String root, 
        long seq, 
        java.lang.String ownAccount, 
        long validUntilBlock
    ) {
        
        this.key = key;
        
        this.chain = chain;
        
        this.token = token;
        
        this.root = root;
        
        this.seq = seq;
        
        this.ownAccount = ownAccount;
        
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
    
    public long seq() {
        return this.seq;
    }
    
    public java.lang.String ownAccount() {
        return this.ownAccount;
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
    public void setSeq(long seq) {
        this.seq = seq;
    }
    public void setOwnAccount(java.lang.String ownAccount) {
        this.ownAccount = ownAccount;
    }
    public void setValidUntilBlock(long validUntilBlock) {
        this.validUntilBlock = validUntilBlock;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof ZetherAnonSetAspRoot) {
            ZetherAnonSetAspRoot t = (ZetherAnonSetAspRoot) other;
            return (
              java.util.Objects.equals(key, t.key) && 
              
              java.util.Objects.equals(chain, t.chain) && 
              
              java.util.Objects.equals(token, t.token) && 
              
              java.util.Objects.equals(root, t.root) && 
              
              seq == t.seq && 
              
              java.util.Objects.equals(ownAccount, t.ownAccount) && 
              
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
        result = 31 * result + java.lang.Long.hashCode(seq);
        result = 31 * result + java.util.Objects.hashCode(ownAccount);
        result = 31 * result + java.lang.Long.hashCode(validUntilBlock);
        return result;
    }

    
    
    

}


