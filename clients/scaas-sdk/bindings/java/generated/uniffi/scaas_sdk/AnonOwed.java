package uniffi.scaas_sdk;

/**
 * A call whose later steps wait (ZAP-0078's owed-step record).
 */
public class AnonOwed {
    private java.lang.String group;
    private AnonReceiveCall call;
    private java.lang.String chain;
    private java.lang.String token;
    private long version;
    /**
     * the version whose record the next step waits for
     */
    private long waitsFor;
    /**
     * this process holds the user's confirmation: the next step needs no new one
     */
    private boolean confirmed;

    public AnonOwed(
        java.lang.String group, 
        AnonReceiveCall call, 
        java.lang.String chain, 
        java.lang.String token, 
        long version, 
        long waitsFor, 
        boolean confirmed
    ) {
        
        this.group = group;
        
        this.call = call;
        
        this.chain = chain;
        
        this.token = token;
        
        this.version = version;
        
        this.waitsFor = waitsFor;
        
        this.confirmed = confirmed;
    }
    
    public java.lang.String group() {
        return this.group;
    }
    
    public AnonReceiveCall call() {
        return this.call;
    }
    
    public java.lang.String chain() {
        return this.chain;
    }
    
    public java.lang.String token() {
        return this.token;
    }
    
    public long version() {
        return this.version;
    }
    
    public long waitsFor() {
        return this.waitsFor;
    }
    
    public boolean confirmed() {
        return this.confirmed;
    }
    public void setGroup(java.lang.String group) {
        this.group = group;
    }
    public void setCall(AnonReceiveCall call) {
        this.call = call;
    }
    public void setChain(java.lang.String chain) {
        this.chain = chain;
    }
    public void setToken(java.lang.String token) {
        this.token = token;
    }
    public void setVersion(long version) {
        this.version = version;
    }
    public void setWaitsFor(long waitsFor) {
        this.waitsFor = waitsFor;
    }
    public void setConfirmed(boolean confirmed) {
        this.confirmed = confirmed;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof AnonOwed) {
            AnonOwed t = (AnonOwed) other;
            return (
              java.util.Objects.equals(group, t.group) && 
              
              java.util.Objects.equals(call, t.call) && 
              
              java.util.Objects.equals(chain, t.chain) && 
              
              java.util.Objects.equals(token, t.token) && 
              
              version == t.version && 
              
              waitsFor == t.waitsFor && 
              
              confirmed == t.confirmed
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(group);
        result = 31 * result + java.util.Objects.hashCode(call);
        result = 31 * result + java.util.Objects.hashCode(chain);
        result = 31 * result + java.util.Objects.hashCode(token);
        result = 31 * result + java.lang.Long.hashCode(version);
        result = 31 * result + java.lang.Long.hashCode(waitsFor);
        result = 31 * result + java.lang.Boolean.hashCode(confirmed);
        return result;
    }

    
    
    

}


