package uniffi.scaas_sdk;

/**
 * `review_pqz_scoped_key`: the key of `signer` that `token` reads, registered on `chain`.
 */
public class RegisterPqzScopedKey {
    private KeyRef signer;
    private java.lang.String chain;
    /**
     * an `OFFCHAIN` token (`0x` + 40 hex): the scope it reads; `None`: the chain's shared scope
     */
    private java.lang.String token;
    /**
     * the last block the registry takes the first write in
     */
    private long validUntilBlock;
    /**
     * `None`: the writes are given to the caller. A self-relay is `GasUnquoted`, a gateway `SubmitPathNone`
     */
    private SubmitPath path;
    /**
     * the holder's word for a token of its own key without the sealed opening ([`AcceptPqzTokenKeyExposure`])
     */
    private AcceptPqzTokenKeyExposure acceptTokenKeyExposure;

    public RegisterPqzScopedKey(
        KeyRef signer, 
        java.lang.String chain, 
        java.lang.String token, 
        long validUntilBlock, 
        SubmitPath path, 
        AcceptPqzTokenKeyExposure acceptTokenKeyExposure
    ) {
        
        this.signer = signer;
        
        this.chain = chain;
        
        this.token = token;
        
        this.validUntilBlock = validUntilBlock;
        
        this.path = path;
        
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
    
    public long validUntilBlock() {
        return this.validUntilBlock;
    }
    
    public SubmitPath path() {
        return this.path;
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
    public void setValidUntilBlock(long validUntilBlock) {
        this.validUntilBlock = validUntilBlock;
    }
    public void setPath(SubmitPath path) {
        this.path = path;
    }
    public void setAcceptTokenKeyExposure(AcceptPqzTokenKeyExposure acceptTokenKeyExposure) {
        this.acceptTokenKeyExposure = acceptTokenKeyExposure;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof RegisterPqzScopedKey) {
            RegisterPqzScopedKey t = (RegisterPqzScopedKey) other;
            return (
              java.util.Objects.equals(signer, t.signer) && 
              
              java.util.Objects.equals(chain, t.chain) && 
              
              java.util.Objects.equals(token, t.token) && 
              
              validUntilBlock == t.validUntilBlock && 
              
              java.util.Objects.equals(path, t.path) && 
              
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
        result = 31 * result + java.lang.Long.hashCode(validUntilBlock);
        result = 31 * result + java.util.Objects.hashCode(path);
        result = 31 * result + java.util.Objects.hashCode(acceptTokenKeyExposure);
        return result;
    }

    
    
    

}


