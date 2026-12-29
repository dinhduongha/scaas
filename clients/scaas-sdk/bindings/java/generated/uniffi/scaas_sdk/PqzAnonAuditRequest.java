package uniffi.scaas_sdk;

/**
 * The auditor's read of one pool.
 */
public class PqzAnonAuditRequest {
    /**
     * the auditor's UA key (`KeyRef::Ua`): its PQZ keys at every version, never a pool handle. An `msig` auditor's is
     * `KeyRef::Msig` with one `Member` slot, whose seed is the wallet that holds the group's PQZ keys; nothing is signed
     */
    private KeyRef signer;
    private java.lang.String chain;
    /**
     * `0x` + 40 hex
     */
    private java.lang.String token;
    /**
     * on an `OFFCHAIN` token: the block its link transactions are looked for from, the token's first one, or a later one where
     * the evidence of every link before it is kept
     */
    private long fromBlock;
    /**
     * the caller's word that the auditor accepts the exposure of its key of `token`, a token with its own key and no opening: the
     * token's verifier can recover that key, and whoever holds it reads every amount the auditor reads in that token. It accepts
     * nothing on another token
     */
    private boolean acceptTokenKeyExposure;

    public PqzAnonAuditRequest(
        KeyRef signer, 
        java.lang.String chain, 
        java.lang.String token, 
        long fromBlock, 
        boolean acceptTokenKeyExposure
    ) {
        
        this.signer = signer;
        
        this.chain = chain;
        
        this.token = token;
        
        this.fromBlock = fromBlock;
        
        this.acceptTokenKeyExposure = acceptTokenKeyExposure;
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
    
    public long fromBlock() {
        return this.fromBlock;
    }
    
    public boolean acceptTokenKeyExposure() {
        return this.acceptTokenKeyExposure;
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
    public void setFromBlock(long fromBlock) {
        this.fromBlock = fromBlock;
    }
    public void setAcceptTokenKeyExposure(boolean acceptTokenKeyExposure) {
        this.acceptTokenKeyExposure = acceptTokenKeyExposure;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof PqzAnonAuditRequest) {
            PqzAnonAuditRequest t = (PqzAnonAuditRequest) other;
            return (
              java.util.Objects.equals(signer, t.signer) && 
              
              java.util.Objects.equals(chain, t.chain) && 
              
              java.util.Objects.equals(token, t.token) && 
              
              fromBlock == t.fromBlock && 
              
              acceptTokenKeyExposure == t.acceptTokenKeyExposure
              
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
        result = 31 * result + java.lang.Long.hashCode(fromBlock);
        result = 31 * result + java.lang.Boolean.hashCode(acceptTokenKeyExposure);
        return result;
    }

    
    
    

}


