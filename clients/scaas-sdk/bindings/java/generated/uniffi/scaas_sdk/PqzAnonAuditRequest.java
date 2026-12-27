package uniffi.scaas_sdk;

/**
 * The auditor's read of one pool.
 */
public class PqzAnonAuditRequest {
    /**
     * the auditor's UA key (`KeyRef::Ua`): its PQZ keys at every version, never a pool handle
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

    public PqzAnonAuditRequest(
        KeyRef signer, 
        java.lang.String chain, 
        java.lang.String token, 
        long fromBlock
    ) {
        
        this.signer = signer;
        
        this.chain = chain;
        
        this.token = token;
        
        this.fromBlock = fromBlock;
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

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof PqzAnonAuditRequest) {
            PqzAnonAuditRequest t = (PqzAnonAuditRequest) other;
            return (
              java.util.Objects.equals(signer, t.signer) && 
              
              java.util.Objects.equals(chain, t.chain) && 
              
              java.util.Objects.equals(token, t.token) && 
              
              fromBlock == t.fromBlock
              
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
        return result;
    }

    
    
    

}


