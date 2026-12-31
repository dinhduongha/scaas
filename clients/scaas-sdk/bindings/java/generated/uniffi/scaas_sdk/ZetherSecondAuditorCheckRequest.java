package uniffi.scaas_sdk;

/**
 * One entry for a member of an `msig` second auditor to check.
 */
public class ZetherSecondAuditorCheckRequest {
    /**
     * the group's Zether public key, 128 bytes
     */
    private java.lang.String y;
    private java.lang.String chain;
    private java.lang.String token;
    private java.lang.String entryRef;

    public ZetherSecondAuditorCheckRequest(
        java.lang.String y, 
        java.lang.String chain, 
        java.lang.String token, 
        java.lang.String entryRef
    ) {
        
        this.y = y;
        
        this.chain = chain;
        
        this.token = token;
        
        this.entryRef = entryRef;
    }
    
    public java.lang.String y() {
        return this.y;
    }
    
    public java.lang.String chain() {
        return this.chain;
    }
    
    public java.lang.String token() {
        return this.token;
    }
    
    public java.lang.String entryRef() {
        return this.entryRef;
    }
    public void setY(java.lang.String y) {
        this.y = y;
    }
    public void setChain(java.lang.String chain) {
        this.chain = chain;
    }
    public void setToken(java.lang.String token) {
        this.token = token;
    }
    public void setEntryRef(java.lang.String entryRef) {
        this.entryRef = entryRef;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof ZetherSecondAuditorCheckRequest) {
            ZetherSecondAuditorCheckRequest t = (ZetherSecondAuditorCheckRequest) other;
            return (
              java.util.Objects.equals(y, t.y) && 
              
              java.util.Objects.equals(chain, t.chain) && 
              
              java.util.Objects.equals(token, t.token) && 
              
              java.util.Objects.equals(entryRef, t.entryRef)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(y);
        result = 31 * result + java.util.Objects.hashCode(chain);
        result = 31 * result + java.util.Objects.hashCode(token);
        result = 31 * result + java.util.Objects.hashCode(entryRef);
        return result;
    }

    
    
    

}


