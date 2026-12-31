package uniffi.scaas_sdk;

/**
 * A part of a second auditor's list on one token.
 */
public class ZetherSecondAuditorListRequest {
    private java.lang.String chain;
    private java.lang.String token;
    /**
     * the second auditor's UA; the list is public
     */
    private java.lang.String ua;
    /**
     * the first position to read: 0, then the last answer's `next`
     */
    private long from;

    public ZetherSecondAuditorListRequest(
        java.lang.String chain, 
        java.lang.String token, 
        java.lang.String ua, 
        long from
    ) {
        
        this.chain = chain;
        
        this.token = token;
        
        this.ua = ua;
        
        this.from = from;
    }
    
    public java.lang.String chain() {
        return this.chain;
    }
    
    public java.lang.String token() {
        return this.token;
    }
    
    public java.lang.String ua() {
        return this.ua;
    }
    
    public long from() {
        return this.from;
    }
    public void setChain(java.lang.String chain) {
        this.chain = chain;
    }
    public void setToken(java.lang.String token) {
        this.token = token;
    }
    public void setUa(java.lang.String ua) {
        this.ua = ua;
    }
    public void setFrom(long from) {
        this.from = from;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof ZetherSecondAuditorListRequest) {
            ZetherSecondAuditorListRequest t = (ZetherSecondAuditorListRequest) other;
            return (
              java.util.Objects.equals(chain, t.chain) && 
              
              java.util.Objects.equals(token, t.token) && 
              
              java.util.Objects.equals(ua, t.ua) && 
              
              from == t.from
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(chain);
        result = 31 * result + java.util.Objects.hashCode(token);
        result = 31 * result + java.util.Objects.hashCode(ua);
        result = 31 * result + java.lang.Long.hashCode(from);
        return result;
    }

    
    
    

}


