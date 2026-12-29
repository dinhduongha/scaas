package uniffi.scaas_sdk;

/**
 * `pqz_anon_ragequit_sign`: the depositor's half.
 */
public class PqzAnonRagequitSign {
    /**
     * the depositor's own pool
     */
    private PqzAnonScanRequest scan;
    private KeyRef key;
    private PqzAnonRagequitHandoff handoff;
    /**
     * the value the depositor confirmed
     */
    private java.lang.String value;
    /**
     * as [`PqzAnonRagequit::own_account`]
     */
    private java.lang.String ownAccount;
    private ConfirmPayerLink ownLink;

    public PqzAnonRagequitSign(
        PqzAnonScanRequest scan, 
        KeyRef key, 
        PqzAnonRagequitHandoff handoff, 
        java.lang.String value, 
        java.lang.String ownAccount, 
        ConfirmPayerLink ownLink
    ) {
        
        this.scan = scan;
        
        this.key = key;
        
        this.handoff = handoff;
        
        this.value = value;
        
        this.ownAccount = ownAccount;
        
        this.ownLink = ownLink;
    }
    
    public PqzAnonScanRequest scan() {
        return this.scan;
    }
    
    public KeyRef key() {
        return this.key;
    }
    
    public PqzAnonRagequitHandoff handoff() {
        return this.handoff;
    }
    
    public java.lang.String value() {
        return this.value;
    }
    
    public java.lang.String ownAccount() {
        return this.ownAccount;
    }
    
    public ConfirmPayerLink ownLink() {
        return this.ownLink;
    }
    public void setScan(PqzAnonScanRequest scan) {
        this.scan = scan;
    }
    public void setKey(KeyRef key) {
        this.key = key;
    }
    public void setHandoff(PqzAnonRagequitHandoff handoff) {
        this.handoff = handoff;
    }
    public void setValue(java.lang.String value) {
        this.value = value;
    }
    public void setOwnAccount(java.lang.String ownAccount) {
        this.ownAccount = ownAccount;
    }
    public void setOwnLink(ConfirmPayerLink ownLink) {
        this.ownLink = ownLink;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof PqzAnonRagequitSign) {
            PqzAnonRagequitSign t = (PqzAnonRagequitSign) other;
            return (
              java.util.Objects.equals(scan, t.scan) && 
              
              java.util.Objects.equals(key, t.key) && 
              
              java.util.Objects.equals(handoff, t.handoff) && 
              
              java.util.Objects.equals(value, t.value) && 
              
              java.util.Objects.equals(ownAccount, t.ownAccount) && 
              
              java.util.Objects.equals(ownLink, t.ownLink)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(scan);
        result = 31 * result + java.util.Objects.hashCode(key);
        result = 31 * result + java.util.Objects.hashCode(handoff);
        result = 31 * result + java.util.Objects.hashCode(value);
        result = 31 * result + java.util.Objects.hashCode(ownAccount);
        result = 31 * result + java.util.Objects.hashCode(ownLink);
        return result;
    }

    
    
    

}


