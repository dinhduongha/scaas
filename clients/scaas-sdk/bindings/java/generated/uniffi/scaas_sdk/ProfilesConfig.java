package uniffi.scaas_sdk;

/**
 * What [`user_profiles_new`] takes (spec §11): the load check (as `BindingConfig`), the root, every profile's `Sdk` limits
 * (`max_concurrent_heavy` also the profiles' Argon2id limiter) and this device's largest Argon2id memory in KiB.
 */
public class ProfilesConfig {
    private int expectApi;
    private long needFeatures;
    private java.lang.String root;
    private Limits limits;
    /**
     * this device's largest Argon2id memory in KiB (spec §7.5): 1,048,576 (1 GiB) on a desktop, 262,144 (256 MiB) on a phone
     * and in a browser (review D-1); an envelope or an export above it is `ProfileKdfTooLarge` before any KDF runs
     */
    private int kdfMaxKib;

    public ProfilesConfig(
        int expectApi, 
        long needFeatures, 
        java.lang.String root, 
        Limits limits, 
        int kdfMaxKib
    ) {
        
        this.expectApi = expectApi;
        
        this.needFeatures = needFeatures;
        
        this.root = root;
        
        this.limits = limits;
        
        this.kdfMaxKib = kdfMaxKib;
    }
    
    public int expectApi() {
        return this.expectApi;
    }
    
    public long needFeatures() {
        return this.needFeatures;
    }
    
    public java.lang.String root() {
        return this.root;
    }
    
    public Limits limits() {
        return this.limits;
    }
    
    public int kdfMaxKib() {
        return this.kdfMaxKib;
    }
    public void setExpectApi(int expectApi) {
        this.expectApi = expectApi;
    }
    public void setNeedFeatures(long needFeatures) {
        this.needFeatures = needFeatures;
    }
    public void setRoot(java.lang.String root) {
        this.root = root;
    }
    public void setLimits(Limits limits) {
        this.limits = limits;
    }
    public void setKdfMaxKib(int kdfMaxKib) {
        this.kdfMaxKib = kdfMaxKib;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof ProfilesConfig) {
            ProfilesConfig t = (ProfilesConfig) other;
            return (
              expectApi == t.expectApi && 
              
              needFeatures == t.needFeatures && 
              
              java.util.Objects.equals(root, t.root) && 
              
              java.util.Objects.equals(limits, t.limits) && 
              
              kdfMaxKib == t.kdfMaxKib
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.lang.Integer.hashCode(expectApi);
        result = 31 * result + java.lang.Long.hashCode(needFeatures);
        result = 31 * result + java.util.Objects.hashCode(root);
        result = 31 * result + java.util.Objects.hashCode(limits);
        result = 31 * result + java.lang.Integer.hashCode(kdfMaxKib);
        return result;
    }

    
    
    

}


