package uniffi.scaas_sdk;

/**
 * One entry for its second auditor to read.
 */
public class PqzSecondAuditorReadRequest {
    /**
     * the second auditor's UA key (`KeyRef::Ua`)
     */
    private KeyRef secondAuditor;
    private java.lang.String chain;
    private java.lang.String token;
    /**
     * the payment's reference, as the list gives it
     */
    private java.lang.String entryRef;

    public PqzSecondAuditorReadRequest(
        KeyRef secondAuditor, 
        java.lang.String chain, 
        java.lang.String token, 
        java.lang.String entryRef
    ) {
        
        this.secondAuditor = secondAuditor;
        
        this.chain = chain;
        
        this.token = token;
        
        this.entryRef = entryRef;
    }
    
    public KeyRef secondAuditor() {
        return this.secondAuditor;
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
    public void setSecondAuditor(KeyRef secondAuditor) {
        this.secondAuditor = secondAuditor;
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
        if (other instanceof PqzSecondAuditorReadRequest) {
            PqzSecondAuditorReadRequest t = (PqzSecondAuditorReadRequest) other;
            return (
              java.util.Objects.equals(secondAuditor, t.secondAuditor) && 
              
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
        result = 31 * result + java.util.Objects.hashCode(secondAuditor);
        result = 31 * result + java.util.Objects.hashCode(chain);
        result = 31 * result + java.util.Objects.hashCode(token);
        result = 31 * result + java.util.Objects.hashCode(entryRef);
        return result;
    }

    
    
    

}


