package uniffi.scaas_sdk;

/**
 * A version of the UA dedicated to a pool: `token` of the chain `chain_uid` receives under `version` alone (ZAP-0087, PQP-0126).
 */
public class AnonDedication {
    /**
     * `0x` hex
     */
    private java.lang.String chainUid;
    private java.lang.String token;
    private long version;

    public AnonDedication(
        java.lang.String chainUid, 
        java.lang.String token, 
        long version
    ) {
        
        this.chainUid = chainUid;
        
        this.token = token;
        
        this.version = version;
    }
    
    public java.lang.String chainUid() {
        return this.chainUid;
    }
    
    public java.lang.String token() {
        return this.token;
    }
    
    public long version() {
        return this.version;
    }
    public void setChainUid(java.lang.String chainUid) {
        this.chainUid = chainUid;
    }
    public void setToken(java.lang.String token) {
        this.token = token;
    }
    public void setVersion(long version) {
        this.version = version;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof AnonDedication) {
            AnonDedication t = (AnonDedication) other;
            return (
              java.util.Objects.equals(chainUid, t.chainUid) && 
              
              java.util.Objects.equals(token, t.token) && 
              
              version == t.version
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(chainUid);
        result = 31 * result + java.util.Objects.hashCode(token);
        result = 31 * result + java.lang.Long.hashCode(version);
        return result;
    }

    
    
    

}


