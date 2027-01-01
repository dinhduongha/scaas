package uniffi.scaas_sdk;

/**
 * One signer of a PQZ verifier, the verifier itself or a member of its `msig`, and the caps its operator tells (VS-0004, VS-0005).
 */
public class PqzSignerConfig {
    /**
     * `0x` + 64 hex
     */
    private java.lang.String ua;
    /**
     * asked first, in order with failover, each known to a row by its label (else a hash of its URL)
     */
    private java.util.List<EndpointConfig> endpoints;
    /**
     * where the request is put when no endpoint took it; with none of either the signer has no path. A store sees the whole request
     */
    private java.util.List<PqzStoreConfig> stores;
    /**
     * the longest signature it takes, in bytes; `None`: 7,856, the least any signer sets
     */
    private java.lang.Integer sigMax;
    /**
     * the longest a request of it lives, in seconds; `None`: 600
     */
    private java.lang.Long requestMaxSecs;
    /**
     * the longest a verdict of it is valid, in seconds; `None`: 300
     */
    private java.lang.Long validMaxSecs;

    public PqzSignerConfig(
        java.lang.String ua, 
        java.util.List<EndpointConfig> endpoints, 
        java.util.List<PqzStoreConfig> stores, 
        java.lang.Integer sigMax, 
        java.lang.Long requestMaxSecs, 
        java.lang.Long validMaxSecs
    ) {
        
        this.ua = ua;
        
        this.endpoints = endpoints;
        
        this.stores = stores;
        
        this.sigMax = sigMax;
        
        this.requestMaxSecs = requestMaxSecs;
        
        this.validMaxSecs = validMaxSecs;
    }
    
    public java.lang.String ua() {
        return this.ua;
    }
    
    public java.util.List<EndpointConfig> endpoints() {
        return this.endpoints;
    }
    
    public java.util.List<PqzStoreConfig> stores() {
        return this.stores;
    }
    
    public java.lang.Integer sigMax() {
        return this.sigMax;
    }
    
    public java.lang.Long requestMaxSecs() {
        return this.requestMaxSecs;
    }
    
    public java.lang.Long validMaxSecs() {
        return this.validMaxSecs;
    }
    public void setUa(java.lang.String ua) {
        this.ua = ua;
    }
    public void setEndpoints(java.util.List<EndpointConfig> endpoints) {
        this.endpoints = endpoints;
    }
    public void setStores(java.util.List<PqzStoreConfig> stores) {
        this.stores = stores;
    }
    public void setSigMax(java.lang.Integer sigMax) {
        this.sigMax = sigMax;
    }
    public void setRequestMaxSecs(java.lang.Long requestMaxSecs) {
        this.requestMaxSecs = requestMaxSecs;
    }
    public void setValidMaxSecs(java.lang.Long validMaxSecs) {
        this.validMaxSecs = validMaxSecs;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof PqzSignerConfig) {
            PqzSignerConfig t = (PqzSignerConfig) other;
            return (
              java.util.Objects.equals(ua, t.ua) && 
              
              java.util.Objects.equals(endpoints, t.endpoints) && 
              
              java.util.Objects.equals(stores, t.stores) && 
              
              java.util.Objects.equals(sigMax, t.sigMax) && 
              
              java.util.Objects.equals(requestMaxSecs, t.requestMaxSecs) && 
              
              java.util.Objects.equals(validMaxSecs, t.validMaxSecs)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(ua);
        result = 31 * result + java.util.Objects.hashCode(endpoints);
        result = 31 * result + java.util.Objects.hashCode(stores);
        result = 31 * result + java.util.Objects.hashCode(sigMax);
        result = 31 * result + java.util.Objects.hashCode(requestMaxSecs);
        result = 31 * result + java.util.Objects.hashCode(validMaxSecs);
        return result;
    }

    
    
    

}


