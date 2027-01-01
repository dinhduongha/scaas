package uniffi.scaas_sdk;

/**
 * The holder's own roll-over on a token with the opening (`mtxRollOverSigned`, CTR-PQZ-0041): the first `n` credits past the
 * account's `rolled` (0: none), at key version `key_version`.
 */
public class PqzOwnerRollOver {
    /**
     * the UA's key (`KeyRef::Ua`), the one that signs
     */
    private KeyRef signer;
    private java.lang.String chain;
    private java.lang.String token;
    private long keyVersion;
    private long n;
    private long validUntilBlock;

    public PqzOwnerRollOver(
        KeyRef signer, 
        java.lang.String chain, 
        java.lang.String token, 
        long keyVersion, 
        long n, 
        long validUntilBlock
    ) {
        
        this.signer = signer;
        
        this.chain = chain;
        
        this.token = token;
        
        this.keyVersion = keyVersion;
        
        this.n = n;
        
        this.validUntilBlock = validUntilBlock;
    }
    
    public KeyRef signer() {
        return this.signer;
    }
    
    public java.lang.String chain() {
        return this.chain;
    }
    
    public java.lang.String token() {
        return this.token;
    }
    
    public long keyVersion() {
        return this.keyVersion;
    }
    
    public long n() {
        return this.n;
    }
    
    public long validUntilBlock() {
        return this.validUntilBlock;
    }
    public void setSigner(KeyRef signer) {
        this.signer = signer;
    }
    public void setChain(java.lang.String chain) {
        this.chain = chain;
    }
    public void setToken(java.lang.String token) {
        this.token = token;
    }
    public void setKeyVersion(long keyVersion) {
        this.keyVersion = keyVersion;
    }
    public void setN(long n) {
        this.n = n;
    }
    public void setValidUntilBlock(long validUntilBlock) {
        this.validUntilBlock = validUntilBlock;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof PqzOwnerRollOver) {
            PqzOwnerRollOver t = (PqzOwnerRollOver) other;
            return (
              java.util.Objects.equals(signer, t.signer) && 
              
              java.util.Objects.equals(chain, t.chain) && 
              
              java.util.Objects.equals(token, t.token) && 
              
              keyVersion == t.keyVersion && 
              
              n == t.n && 
              
              validUntilBlock == t.validUntilBlock
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(signer);
        result = 31 * result + java.util.Objects.hashCode(chain);
        result = 31 * result + java.util.Objects.hashCode(token);
        result = 31 * result + java.lang.Long.hashCode(keyVersion);
        result = 31 * result + java.lang.Long.hashCode(n);
        result = 31 * result + java.lang.Long.hashCode(validUntilBlock);
        return result;
    }

    
    
    

}


