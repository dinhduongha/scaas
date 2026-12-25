package uniffi.scaas_sdk;

/**
 * The seller's incoming taxed payments between two blocks.
 */
public class PqzTaxReceivedRequest {
    /**
     * the seller's UA key
     */
    private KeyRef signer;
    private java.lang.String chain;
    private java.lang.String token;
    private long fromBlock;
    /**
     * `None`: the final block; at most 10,000 blocks from `from_block`
     */
    private java.lang.Long toBlock;

    public PqzTaxReceivedRequest(
        KeyRef signer, 
        java.lang.String chain, 
        java.lang.String token, 
        long fromBlock, 
        java.lang.Long toBlock
    ) {
        
        this.signer = signer;
        
        this.chain = chain;
        
        this.token = token;
        
        this.fromBlock = fromBlock;
        
        this.toBlock = toBlock;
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
    
    public java.lang.Long toBlock() {
        return this.toBlock;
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
    public void setToBlock(java.lang.Long toBlock) {
        this.toBlock = toBlock;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof PqzTaxReceivedRequest) {
            PqzTaxReceivedRequest t = (PqzTaxReceivedRequest) other;
            return (
              java.util.Objects.equals(signer, t.signer) && 
              
              java.util.Objects.equals(chain, t.chain) && 
              
              java.util.Objects.equals(token, t.token) && 
              
              fromBlock == t.fromBlock && 
              
              java.util.Objects.equals(toBlock, t.toBlock)
              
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
        result = 31 * result + java.util.Objects.hashCode(toBlock);
        return result;
    }

    
    
    

}


