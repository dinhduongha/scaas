package uniffi.scaas_sdk;

/**
 * `zether_anon_ragequit_sign`: the depositor's half.
 */
public class ZetherAnonRagequitSign {
    /**
     * the pool and the depositor's UA
     */
    private ZetherAnonScanRequest scan;
    private KeyRef key;
    private ZetherAnonRagequitHandoff handoff;
    /**
     * the user's own native account sends it in place of a gateway, by its address (ZAP-0059 "The own account"): no gateway is
     * asked, and `submit` takes that account's path alone
     */
    private java.lang.String ownAccount;
    /**
     * the value the depositor confirmed
     */
    private java.lang.String value;

    public ZetherAnonRagequitSign(
        ZetherAnonScanRequest scan, 
        KeyRef key, 
        ZetherAnonRagequitHandoff handoff, 
        java.lang.String ownAccount, 
        java.lang.String value
    ) {
        
        this.scan = scan;
        
        this.key = key;
        
        this.handoff = handoff;
        
        this.ownAccount = ownAccount;
        
        this.value = value;
    }
    
    public ZetherAnonScanRequest scan() {
        return this.scan;
    }
    
    public KeyRef key() {
        return this.key;
    }
    
    public ZetherAnonRagequitHandoff handoff() {
        return this.handoff;
    }
    
    public java.lang.String ownAccount() {
        return this.ownAccount;
    }
    
    public java.lang.String value() {
        return this.value;
    }
    public void setScan(ZetherAnonScanRequest scan) {
        this.scan = scan;
    }
    public void setKey(KeyRef key) {
        this.key = key;
    }
    public void setHandoff(ZetherAnonRagequitHandoff handoff) {
        this.handoff = handoff;
    }
    public void setOwnAccount(java.lang.String ownAccount) {
        this.ownAccount = ownAccount;
    }
    public void setValue(java.lang.String value) {
        this.value = value;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof ZetherAnonRagequitSign) {
            ZetherAnonRagequitSign t = (ZetherAnonRagequitSign) other;
            return (
              java.util.Objects.equals(scan, t.scan) && 
              
              java.util.Objects.equals(key, t.key) && 
              
              java.util.Objects.equals(handoff, t.handoff) && 
              
              java.util.Objects.equals(ownAccount, t.ownAccount) && 
              
              java.util.Objects.equals(value, t.value)
              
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
        result = 31 * result + java.util.Objects.hashCode(ownAccount);
        result = 31 * result + java.util.Objects.hashCode(value);
        return result;
    }

    
    
    

}


