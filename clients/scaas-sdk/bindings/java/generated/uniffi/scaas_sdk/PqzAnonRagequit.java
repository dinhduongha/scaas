package uniffi.scaas_sdk;

/**
 * `pqz_anon_ragequit`: a note's whole live value back to the account that deposited it.
 */
public class PqzAnonRagequit {
    /**
     * the depositor's pool; its `asp` stays empty
     */
    private PqzAnonScanRequest scan;
    /**
     * the depositor's key: it signs the operation; an `msig`'s slots do, and its members on other devices take
     * [`Confidential::pqz_anon_ragequit_prove`]'s handoff instead
     */
    private KeyRef key;
    private PqzAnonNoteId note;
    /**
     * the note's value the person confirmed
     */
    private java.lang.String value;
    /**
     * a credit of the depositor's own PQZ account, else public units
     */
    private boolean hidden;
    /**
     * the blocks from the head to its `validUntilBlock`
     */
    private long validBlocks;
    /**
     * the user's own native account that sends it, in place of a gateway (PQP-0093 "The own account"): the chain shows it beside the
     * depositor and this exit for good
     */
    private java.lang.String ownAccount;
    /**
     * the confirmation that names that account
     */
    private ConfirmPayerLink ownLink;

    public PqzAnonRagequit(
        PqzAnonScanRequest scan, 
        KeyRef key, 
        PqzAnonNoteId note, 
        java.lang.String value, 
        boolean hidden, 
        long validBlocks, 
        java.lang.String ownAccount, 
        ConfirmPayerLink ownLink
    ) {
        
        this.scan = scan;
        
        this.key = key;
        
        this.note = note;
        
        this.value = value;
        
        this.hidden = hidden;
        
        this.validBlocks = validBlocks;
        
        this.ownAccount = ownAccount;
        
        this.ownLink = ownLink;
    }
    
    public PqzAnonScanRequest scan() {
        return this.scan;
    }
    
    public KeyRef key() {
        return this.key;
    }
    
    public PqzAnonNoteId note() {
        return this.note;
    }
    
    public java.lang.String value() {
        return this.value;
    }
    
    public boolean hidden() {
        return this.hidden;
    }
    
    public long validBlocks() {
        return this.validBlocks;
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
    public void setNote(PqzAnonNoteId note) {
        this.note = note;
    }
    public void setValue(java.lang.String value) {
        this.value = value;
    }
    public void setHidden(boolean hidden) {
        this.hidden = hidden;
    }
    public void setValidBlocks(long validBlocks) {
        this.validBlocks = validBlocks;
    }
    public void setOwnAccount(java.lang.String ownAccount) {
        this.ownAccount = ownAccount;
    }
    public void setOwnLink(ConfirmPayerLink ownLink) {
        this.ownLink = ownLink;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof PqzAnonRagequit) {
            PqzAnonRagequit t = (PqzAnonRagequit) other;
            return (
              java.util.Objects.equals(scan, t.scan) && 
              
              java.util.Objects.equals(key, t.key) && 
              
              java.util.Objects.equals(note, t.note) && 
              
              java.util.Objects.equals(value, t.value) && 
              
              hidden == t.hidden && 
              
              validBlocks == t.validBlocks && 
              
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
        result = 31 * result + java.util.Objects.hashCode(note);
        result = 31 * result + java.util.Objects.hashCode(value);
        result = 31 * result + java.lang.Boolean.hashCode(hidden);
        result = 31 * result + java.lang.Long.hashCode(validBlocks);
        result = 31 * result + java.util.Objects.hashCode(ownAccount);
        result = 31 * result + java.util.Objects.hashCode(ownLink);
        return result;
    }

    
    
    

}


