package uniffi.scaas_sdk;

/**
 * The received payments of `signer`'s UA on `token` to list, from a place on.
 */
public class PqzReceivedRequest {
    /**
     * the UA's key (`KeyRef::Ua`)
     */
    private KeyRef signer;
    private java.lang.String chain;
    /**
     * `0x` + 40 hex
     */
    private java.lang.String token;
    /**
     * the place to go on from: the key version, and how many of its credits are handled; 0 and 0: the first
     */
    private long keyVersion;
    private long handled;
    /**
     * how many payers of a shield slot to read, at most 256
     */
    private int payers;

    public PqzReceivedRequest(
        KeyRef signer, 
        java.lang.String chain, 
        java.lang.String token, 
        long keyVersion, 
        long handled, 
        int payers
    ) {
        
        this.signer = signer;
        
        this.chain = chain;
        
        this.token = token;
        
        this.keyVersion = keyVersion;
        
        this.handled = handled;
        
        this.payers = payers;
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
    
    public long keyVersion() {
        return this.keyVersion;
    }
    
    public long handled() {
        return this.handled;
    }
    
    public int payers() {
        return this.payers;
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
    public void setKeyVersion(long keyVersion) {
        this.keyVersion = keyVersion;
    }
    public void setHandled(long handled) {
        this.handled = handled;
    }
    public void setPayers(int payers) {
        this.payers = payers;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof PqzReceivedRequest) {
            PqzReceivedRequest t = (PqzReceivedRequest) other;
            return (
              java.util.Objects.equals(signer, t.signer) && 
              
              java.util.Objects.equals(chain, t.chain) && 
              
              java.util.Objects.equals(token, t.token) && 
              
              keyVersion == t.keyVersion && 
              
              handled == t.handled && 
              
              payers == t.payers
              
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
        result = 31 * result + java.lang.Long.hashCode(keyVersion);
        result = 31 * result + java.lang.Long.hashCode(handled);
        result = 31 * result + java.lang.Integer.hashCode(payers);
        return result;
    }

    
    
    

}


