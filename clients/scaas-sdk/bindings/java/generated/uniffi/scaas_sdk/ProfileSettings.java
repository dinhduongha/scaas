package uniffi.scaas_sdk;

public class ProfileSettings {
    private long rev;
    private ChainSettingsMap chains;
    private Caps caps;
    private java.lang.String defaultChain;
    private java.lang.Long idleLockS;
    private boolean clipboard;
    private java.util.List<CredentialRef> credentials;

    public ProfileSettings(
        long rev, 
        ChainSettingsMap chains, 
        Caps caps, 
        java.lang.String defaultChain, 
        java.lang.Long idleLockS, 
        boolean clipboard, 
        java.util.List<CredentialRef> credentials
    ) {
        
        this.rev = rev;
        
        this.chains = chains;
        
        this.caps = caps;
        
        this.defaultChain = defaultChain;
        
        this.idleLockS = idleLockS;
        
        this.clipboard = clipboard;
        
        this.credentials = credentials;
    }
    
    public long rev() {
        return this.rev;
    }
    
    public ChainSettingsMap chains() {
        return this.chains;
    }
    
    public Caps caps() {
        return this.caps;
    }
    
    public java.lang.String defaultChain() {
        return this.defaultChain;
    }
    
    public java.lang.Long idleLockS() {
        return this.idleLockS;
    }
    
    public boolean clipboard() {
        return this.clipboard;
    }
    
    public java.util.List<CredentialRef> credentials() {
        return this.credentials;
    }
    public void setRev(long rev) {
        this.rev = rev;
    }
    public void setChains(ChainSettingsMap chains) {
        this.chains = chains;
    }
    public void setCaps(Caps caps) {
        this.caps = caps;
    }
    public void setDefaultChain(java.lang.String defaultChain) {
        this.defaultChain = defaultChain;
    }
    public void setIdleLockS(java.lang.Long idleLockS) {
        this.idleLockS = idleLockS;
    }
    public void setClipboard(boolean clipboard) {
        this.clipboard = clipboard;
    }
    public void setCredentials(java.util.List<CredentialRef> credentials) {
        this.credentials = credentials;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof ProfileSettings) {
            ProfileSettings t = (ProfileSettings) other;
            return (
              rev == t.rev && 
              
              java.util.Objects.equals(chains, t.chains) && 
              
              java.util.Objects.equals(caps, t.caps) && 
              
              java.util.Objects.equals(defaultChain, t.defaultChain) && 
              
              java.util.Objects.equals(idleLockS, t.idleLockS) && 
              
              clipboard == t.clipboard && 
              
              java.util.Objects.equals(credentials, t.credentials)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.lang.Long.hashCode(rev);
        result = 31 * result + java.util.Objects.hashCode(chains);
        result = 31 * result + java.util.Objects.hashCode(caps);
        result = 31 * result + java.util.Objects.hashCode(defaultChain);
        result = 31 * result + java.util.Objects.hashCode(idleLockS);
        result = 31 * result + java.lang.Boolean.hashCode(clipboard);
        result = 31 * result + java.util.Objects.hashCode(credentials);
        return result;
    }

    
    
    

}


