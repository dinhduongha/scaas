package uniffi.scaas_sdk;

/**
 * One balance entry for its auditor to read, by its place alone.
 */
public class ZetherAuditReadRequest {
    /**
     * the seed and its Zether account whose key is the auditor's
     */
    private java.lang.String seed;
    private int account;
    private java.lang.String chain;
    private java.lang.String token;
    /**
     * the account that made the entry, and its send counter then
     */
    private java.lang.String fromUa;
    private long sendCounter;
    /**
     * the BSGS table and bound bits (`None`: the facade's defaults for this target)
     */
    private java.lang.Integer tableBits;
    private java.lang.Integer boundBits;

    public ZetherAuditReadRequest(
        java.lang.String seed, 
        int account, 
        java.lang.String chain, 
        java.lang.String token, 
        java.lang.String fromUa, 
        long sendCounter, 
        java.lang.Integer tableBits, 
        java.lang.Integer boundBits
    ) {
        
        this.seed = seed;
        
        this.account = account;
        
        this.chain = chain;
        
        this.token = token;
        
        this.fromUa = fromUa;
        
        this.sendCounter = sendCounter;
        
        this.tableBits = tableBits;
        
        this.boundBits = boundBits;
    }
    
    public java.lang.String seed() {
        return this.seed;
    }
    
    public int account() {
        return this.account;
    }
    
    public java.lang.String chain() {
        return this.chain;
    }
    
    public java.lang.String token() {
        return this.token;
    }
    
    public java.lang.String fromUa() {
        return this.fromUa;
    }
    
    public long sendCounter() {
        return this.sendCounter;
    }
    
    public java.lang.Integer tableBits() {
        return this.tableBits;
    }
    
    public java.lang.Integer boundBits() {
        return this.boundBits;
    }
    public void setSeed(java.lang.String seed) {
        this.seed = seed;
    }
    public void setAccount(int account) {
        this.account = account;
    }
    public void setChain(java.lang.String chain) {
        this.chain = chain;
    }
    public void setToken(java.lang.String token) {
        this.token = token;
    }
    public void setFromUa(java.lang.String fromUa) {
        this.fromUa = fromUa;
    }
    public void setSendCounter(long sendCounter) {
        this.sendCounter = sendCounter;
    }
    public void setTableBits(java.lang.Integer tableBits) {
        this.tableBits = tableBits;
    }
    public void setBoundBits(java.lang.Integer boundBits) {
        this.boundBits = boundBits;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof ZetherAuditReadRequest) {
            ZetherAuditReadRequest t = (ZetherAuditReadRequest) other;
            return (
              java.util.Objects.equals(seed, t.seed) && 
              
              account == t.account && 
              
              java.util.Objects.equals(chain, t.chain) && 
              
              java.util.Objects.equals(token, t.token) && 
              
              java.util.Objects.equals(fromUa, t.fromUa) && 
              
              sendCounter == t.sendCounter && 
              
              java.util.Objects.equals(tableBits, t.tableBits) && 
              
              java.util.Objects.equals(boundBits, t.boundBits)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(seed);
        result = 31 * result + java.lang.Integer.hashCode(account);
        result = 31 * result + java.util.Objects.hashCode(chain);
        result = 31 * result + java.util.Objects.hashCode(token);
        result = 31 * result + java.util.Objects.hashCode(fromUa);
        result = 31 * result + java.lang.Long.hashCode(sendCounter);
        result = 31 * result + java.util.Objects.hashCode(tableBits);
        result = 31 * result + java.util.Objects.hashCode(boundBits);
        return result;
    }

    
    
    

}


