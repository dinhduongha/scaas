package uniffi.scaas_sdk;

/**
 * A PQZ balance read (spec §9.2, §9.4): the account of the UA key `signer` (a PQZ-capable kind, `KeyRef::Ua`) at key
 * version `key_version`, whose PQZ key is the wallet's of the same account, index and version (spec §7), of the class the token
 * reads (CTR-PQZ-0037).
 */
public class PqzBalanceRequest {
    private KeyRef signer;
    private java.lang.String chain;
    /**
     * the token, `0x` + 40 hex
     */
    private java.lang.String token;
    private long keyVersion;
    /**
     * the holder's word on the exposure of its key of `token`, on a token of its own key without the opening alone: what it holds there
     * is decrypted under that key. Shown to the holder before; none: not given
     */
    private AcceptPqzTokenKeyExposure acceptTokenKeyExposure;

    public PqzBalanceRequest(
        KeyRef signer, 
        java.lang.String chain, 
        java.lang.String token, 
        long keyVersion, 
        AcceptPqzTokenKeyExposure acceptTokenKeyExposure
    ) {
        
        this.signer = signer;
        
        this.chain = chain;
        
        this.token = token;
        
        this.keyVersion = keyVersion;
        
        this.acceptTokenKeyExposure = acceptTokenKeyExposure;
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
    
    public AcceptPqzTokenKeyExposure acceptTokenKeyExposure() {
        return this.acceptTokenKeyExposure;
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
    public void setAcceptTokenKeyExposure(AcceptPqzTokenKeyExposure acceptTokenKeyExposure) {
        this.acceptTokenKeyExposure = acceptTokenKeyExposure;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof PqzBalanceRequest) {
            PqzBalanceRequest t = (PqzBalanceRequest) other;
            return (
              java.util.Objects.equals(signer, t.signer) && 
              
              java.util.Objects.equals(chain, t.chain) && 
              
              java.util.Objects.equals(token, t.token) && 
              
              keyVersion == t.keyVersion && 
              
              java.util.Objects.equals(acceptTokenKeyExposure, t.acceptTokenKeyExposure)
              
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
        result = 31 * result + java.util.Objects.hashCode(acceptTokenKeyExposure);
        return result;
    }

    
    
    

}


