package uniffi.scaas_sdk;

public class ChainSettings {
    private java.util.List<Endpoint> endpoints;
    private boolean strictMajority;
    private Caps caps;

    public ChainSettings(
        java.util.List<Endpoint> endpoints, 
        boolean strictMajority, 
        Caps caps
    ) {
        
        this.endpoints = endpoints;
        
        this.strictMajority = strictMajority;
        
        this.caps = caps;
    }
    
    public java.util.List<Endpoint> endpoints() {
        return this.endpoints;
    }
    
    public boolean strictMajority() {
        return this.strictMajority;
    }
    
    public Caps caps() {
        return this.caps;
    }
    public void setEndpoints(java.util.List<Endpoint> endpoints) {
        this.endpoints = endpoints;
    }
    public void setStrictMajority(boolean strictMajority) {
        this.strictMajority = strictMajority;
    }
    public void setCaps(Caps caps) {
        this.caps = caps;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof ChainSettings) {
            ChainSettings t = (ChainSettings) other;
            return (
              java.util.Objects.equals(endpoints, t.endpoints) && 
              
              strictMajority == t.strictMajority && 
              
              java.util.Objects.equals(caps, t.caps)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(endpoints);
        result = 31 * result + java.lang.Boolean.hashCode(strictMajority);
        result = 31 * result + java.util.Objects.hashCode(caps);
        return result;
    }

    
    
    

}


