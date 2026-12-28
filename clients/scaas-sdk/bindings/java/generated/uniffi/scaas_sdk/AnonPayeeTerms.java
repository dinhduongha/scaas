package uniffi.scaas_sdk;

/**
 * A payee's terms as the person confirms them (ZAP-0075, PQP-0114).
 */
public class AnonPayeeTerms {
    /**
     * the recipient UA
     */
    private java.lang.String recipient;
    private long kemVersion;
    private java.lang.String kemPkHash;
    private int k;
    private java.lang.String aK;

    public AnonPayeeTerms(
        java.lang.String recipient, 
        long kemVersion, 
        java.lang.String kemPkHash, 
        int k, 
        java.lang.String aK
    ) {
        
        this.recipient = recipient;
        
        this.kemVersion = kemVersion;
        
        this.kemPkHash = kemPkHash;
        
        this.k = k;
        
        this.aK = aK;
    }
    
    public java.lang.String recipient() {
        return this.recipient;
    }
    
    public long kemVersion() {
        return this.kemVersion;
    }
    
    public java.lang.String kemPkHash() {
        return this.kemPkHash;
    }
    
    public int k() {
        return this.k;
    }
    
    public java.lang.String aK() {
        return this.aK;
    }
    public void setRecipient(java.lang.String recipient) {
        this.recipient = recipient;
    }
    public void setKemVersion(long kemVersion) {
        this.kemVersion = kemVersion;
    }
    public void setKemPkHash(java.lang.String kemPkHash) {
        this.kemPkHash = kemPkHash;
    }
    public void setK(int k) {
        this.k = k;
    }
    public void setAK(java.lang.String aK) {
        this.aK = aK;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof AnonPayeeTerms) {
            AnonPayeeTerms t = (AnonPayeeTerms) other;
            return (
              java.util.Objects.equals(recipient, t.recipient) && 
              
              kemVersion == t.kemVersion && 
              
              java.util.Objects.equals(kemPkHash, t.kemPkHash) && 
              
              k == t.k && 
              
              java.util.Objects.equals(aK, t.aK)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(recipient);
        result = 31 * result + java.lang.Long.hashCode(kemVersion);
        result = 31 * result + java.util.Objects.hashCode(kemPkHash);
        result = 31 * result + java.lang.Integer.hashCode(k);
        result = 31 * result + java.util.Objects.hashCode(aK);
        return result;
    }

    
    
    

}


