package uniffi.scaas_sdk;

/**
 * The holder's acceptance of the exposure of its key of one token, `token` on the chain `chain_uid`, given with each request that
 * decrypts under that key: a token of its own key without the opening. That token's verifier can recover the key, and whoever holds it
 * reads every amount of the holder in that token. The caller's statement that the holder was shown this and agreed; the SDK keeps none,
 * takes none of another token or chain, and makes none for the holder.
 */
public class AcceptPqzTokenKeyExposure {
    /**
     * `0x` + 64 hex
     */
    private java.lang.String chainUid;
    /**
     * `0x` + 40 hex
     */
    private java.lang.String token;

    public AcceptPqzTokenKeyExposure(
        java.lang.String chainUid, 
        java.lang.String token
    ) {
        
        this.chainUid = chainUid;
        
        this.token = token;
    }
    
    public java.lang.String chainUid() {
        return this.chainUid;
    }
    
    public java.lang.String token() {
        return this.token;
    }
    public void setChainUid(java.lang.String chainUid) {
        this.chainUid = chainUid;
    }
    public void setToken(java.lang.String token) {
        this.token = token;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof AcceptPqzTokenKeyExposure) {
            AcceptPqzTokenKeyExposure t = (AcceptPqzTokenKeyExposure) other;
            return (
              java.util.Objects.equals(chainUid, t.chainUid) && 
              
              java.util.Objects.equals(token, t.token)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(chainUid);
        result = 31 * result + java.util.Objects.hashCode(token);
        return result;
    }

    
    
    

}


