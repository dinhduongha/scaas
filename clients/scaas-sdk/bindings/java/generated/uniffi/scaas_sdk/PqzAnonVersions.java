package uniffi.scaas_sdk;

/**
 * A UA's payment KEM versions and what each is for on one chain.
 */
public class PqzAnonVersions {
    private java.util.List<PqzAnonVersion> versions;
    private AnonPaymentNotice notice;

    public PqzAnonVersions(
        java.util.List<PqzAnonVersion> versions, 
        AnonPaymentNotice notice
    ) {
        
        this.versions = versions;
        
        this.notice = notice;
    }
    
    public java.util.List<PqzAnonVersion> versions() {
        return this.versions;
    }
    
    public AnonPaymentNotice notice() {
        return this.notice;
    }
    public void setVersions(java.util.List<PqzAnonVersion> versions) {
        this.versions = versions;
    }
    public void setNotice(AnonPaymentNotice notice) {
        this.notice = notice;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof PqzAnonVersions) {
            PqzAnonVersions t = (PqzAnonVersions) other;
            return (
              java.util.Objects.equals(versions, t.versions) && 
              
              java.util.Objects.equals(notice, t.notice)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(versions);
        result = 31 * result + java.util.Objects.hashCode(notice);
        return result;
    }

    
    
    

}


