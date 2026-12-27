package uniffi.scaas_sdk;

/**
 * A UA's versions and what each is for on one chain.
 */
public class ZetherAnonVersions {
    private java.util.List<ZetherAnonVersion> versions;
    private AnonPaymentNotice notice;
    /**
     * the last published version where it is a token's own (ZTX-0004): until a shared one is published after it, whoever is
     * given its key also reads `payNo` in the envelopes of taxed payments on every other token
     */
    private java.lang.Long taxedEnvelopes;

    public ZetherAnonVersions(
        java.util.List<ZetherAnonVersion> versions, 
        AnonPaymentNotice notice, 
        java.lang.Long taxedEnvelopes
    ) {
        
        this.versions = versions;
        
        this.notice = notice;
        
        this.taxedEnvelopes = taxedEnvelopes;
    }
    
    public java.util.List<ZetherAnonVersion> versions() {
        return this.versions;
    }
    
    public AnonPaymentNotice notice() {
        return this.notice;
    }
    
    public java.lang.Long taxedEnvelopes() {
        return this.taxedEnvelopes;
    }
    public void setVersions(java.util.List<ZetherAnonVersion> versions) {
        this.versions = versions;
    }
    public void setNotice(AnonPaymentNotice notice) {
        this.notice = notice;
    }
    public void setTaxedEnvelopes(java.lang.Long taxedEnvelopes) {
        this.taxedEnvelopes = taxedEnvelopes;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof ZetherAnonVersions) {
            ZetherAnonVersions t = (ZetherAnonVersions) other;
            return (
              java.util.Objects.equals(versions, t.versions) && 
              
              java.util.Objects.equals(notice, t.notice) && 
              
              java.util.Objects.equals(taxedEnvelopes, t.taxedEnvelopes)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(versions);
        result = 31 * result + java.util.Objects.hashCode(notice);
        result = 31 * result + java.util.Objects.hashCode(taxedEnvelopes);
        return result;
    }

    
    
    

}


