package uniffi.scaas_sdk;

/**
 * An auditor's consent to enter a Zether token's auditor list (ABS-0006): `AuditorListConsent(token, auditor,
 * keyVersion, chainUid)` in the token's domain, no epoch; `keyVersion` is 0, since on Zether the auditor's UA is its key.
 */
public class AuditorListConsent {
    /**
     * the auditor's Zether UA (`kind` 0x0141)
     */
    private KeyRef signer;
    private java.lang.String chain;
    private java.lang.String token;

    public AuditorListConsent(
        KeyRef signer, 
        java.lang.String chain, 
        java.lang.String token
    ) {
        
        this.signer = signer;
        
        this.chain = chain;
        
        this.token = token;
    }
    
    public KeyRef signer() {
        return this.signer;
    }
    
    public java.lang.String chain() {
        return this.chain;
    }
    
    public java.lang.String token() {
        return this.token;
    }
    public void setSigner(KeyRef signer) {
        this.signer = signer;
    }
    public void setChain(java.lang.String chain) {
        this.chain = chain;
    }
    public void setToken(java.lang.String token) {
        this.token = token;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof AuditorListConsent) {
            AuditorListConsent t = (AuditorListConsent) other;
            return (
              java.util.Objects.equals(signer, t.signer) && 
              
              java.util.Objects.equals(chain, t.chain) && 
              
              java.util.Objects.equals(token, t.token)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(signer);
        result = 31 * result + java.util.Objects.hashCode(chain);
        result = 31 * result + java.util.Objects.hashCode(token);
        return result;
    }

    
    
    

}


