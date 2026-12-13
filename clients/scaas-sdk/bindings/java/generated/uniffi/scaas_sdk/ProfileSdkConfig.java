package uniffi.scaas_sdk;

/**
 * What `UserProfile::sdk` takes: the chain profiles, the passkey RP ID, the module gas tables, the limits (`None` the
 * profiles'; the profile's settings only lower them); the runtime is the `Sdk`'s own and the clock the device's (as
 * `BindingConfig`).
 */
public class ProfileSdkConfig {
    private java.util.List<ChainProfile> chainProfiles;
    private java.lang.String rpId;
    private java.util.List<GasTable> gasTables;
    private Limits limits;

    public ProfileSdkConfig(
        java.util.List<ChainProfile> chainProfiles, 
        java.lang.String rpId, 
        java.util.List<GasTable> gasTables, 
        Limits limits
    ) {
        
        this.chainProfiles = chainProfiles;
        
        this.rpId = rpId;
        
        this.gasTables = gasTables;
        
        this.limits = limits;
    }
    
    public java.util.List<ChainProfile> chainProfiles() {
        return this.chainProfiles;
    }
    
    public java.lang.String rpId() {
        return this.rpId;
    }
    
    public java.util.List<GasTable> gasTables() {
        return this.gasTables;
    }
    
    public Limits limits() {
        return this.limits;
    }
    public void setChainProfiles(java.util.List<ChainProfile> chainProfiles) {
        this.chainProfiles = chainProfiles;
    }
    public void setRpId(java.lang.String rpId) {
        this.rpId = rpId;
    }
    public void setGasTables(java.util.List<GasTable> gasTables) {
        this.gasTables = gasTables;
    }
    public void setLimits(Limits limits) {
        this.limits = limits;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof ProfileSdkConfig) {
            ProfileSdkConfig t = (ProfileSdkConfig) other;
            return (
              java.util.Objects.equals(chainProfiles, t.chainProfiles) && 
              
              java.util.Objects.equals(rpId, t.rpId) && 
              
              java.util.Objects.equals(gasTables, t.gasTables) && 
              
              java.util.Objects.equals(limits, t.limits)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(chainProfiles);
        result = 31 * result + java.util.Objects.hashCode(rpId);
        result = 31 * result + java.util.Objects.hashCode(gasTables);
        result = 31 * result + java.util.Objects.hashCode(limits);
        return result;
    }

    
    
    

}


