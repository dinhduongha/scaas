package uniffi.scaas_sdk;

/**
 * `zether_anon_ragequit`: the label's depositor takes a note of its own back to the account the deposit came from.
 */
public class ZetherAnonRagequit {
    /**
     * the pool, the UA whose note it is and how it is scanned
     */
    private ZetherAnonScanRequest scan;
    /**
     * that UA's key: a UA's, a native EVM one or, for a hidden deposit, the Zether account's
     */
    private KeyRef key;
    private ZetherAnonNoteRef note;
    /**
     * the note's value the person confirmed
     */
    private java.lang.String value;
    /**
     * the user's own native account sends it in place of a gateway, by its address (ZAP-0059 "The own account"): no gateway is
     * asked, and `submit` takes that account's path alone
     */
    private java.lang.String ownAccount;
    private long validUntilBlock;

    public ZetherAnonRagequit(
        ZetherAnonScanRequest scan, 
        KeyRef key, 
        ZetherAnonNoteRef note, 
        java.lang.String value, 
        java.lang.String ownAccount, 
        long validUntilBlock
    ) {
        
        this.scan = scan;
        
        this.key = key;
        
        this.note = note;
        
        this.value = value;
        
        this.ownAccount = ownAccount;
        
        this.validUntilBlock = validUntilBlock;
    }
    
    public ZetherAnonScanRequest scan() {
        return this.scan;
    }
    
    public KeyRef key() {
        return this.key;
    }
    
    public ZetherAnonNoteRef note() {
        return this.note;
    }
    
    public java.lang.String value() {
        return this.value;
    }
    
    public java.lang.String ownAccount() {
        return this.ownAccount;
    }
    
    public long validUntilBlock() {
        return this.validUntilBlock;
    }
    public void setScan(ZetherAnonScanRequest scan) {
        this.scan = scan;
    }
    public void setKey(KeyRef key) {
        this.key = key;
    }
    public void setNote(ZetherAnonNoteRef note) {
        this.note = note;
    }
    public void setValue(java.lang.String value) {
        this.value = value;
    }
    public void setOwnAccount(java.lang.String ownAccount) {
        this.ownAccount = ownAccount;
    }
    public void setValidUntilBlock(long validUntilBlock) {
        this.validUntilBlock = validUntilBlock;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof ZetherAnonRagequit) {
            ZetherAnonRagequit t = (ZetherAnonRagequit) other;
            return (
              java.util.Objects.equals(scan, t.scan) && 
              
              java.util.Objects.equals(key, t.key) && 
              
              java.util.Objects.equals(note, t.note) && 
              
              java.util.Objects.equals(value, t.value) && 
              
              java.util.Objects.equals(ownAccount, t.ownAccount) && 
              
              validUntilBlock == t.validUntilBlock
              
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
        result = 31 * result + java.util.Objects.hashCode(ownAccount);
        result = 31 * result + java.lang.Long.hashCode(validUntilBlock);
        return result;
    }

    
    
    

}


