package uniffi.scaas_sdk;

/**
 * The taxed payments of one PQZ holder to list, by its own send counter.
 */
public class PqzTaxSentRequest {
    /**
     * the holder's UA key
     */
    private KeyRef signer;
    private java.lang.String chain;
    private java.lang.String token;
    /**
     * the first counter to read: 0 after a restore, then the last answer's `next`
     */
    private long from;

    public PqzTaxSentRequest(
        KeyRef signer, 
        java.lang.String chain, 
        java.lang.String token, 
        long from
    ) {
        
        this.signer = signer;
        
        this.chain = chain;
        
        this.token = token;
        
        this.from = from;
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
    
    public long from() {
        return this.from;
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
    public void setFrom(long from) {
        this.from = from;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof PqzTaxSentRequest) {
            PqzTaxSentRequest t = (PqzTaxSentRequest) other;
            return (
              java.util.Objects.equals(signer, t.signer) && 
              
              java.util.Objects.equals(chain, t.chain) && 
              
              java.util.Objects.equals(token, t.token) && 
              
              from == t.from
              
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
        result = 31 * result + java.lang.Long.hashCode(from);
        return result;
    }

    
    
    

}


