package uniffi.scaas_sdk;

/**
 * What one receive call is asked for.
 */
public class AnonReceiveRequest {
    /**
     * the open set whose pool keys receive
     */
    private java.lang.String seed;
    /**
     * the UA's own key: it names the UA and signs its registry records
     */
    private KeyRef key;
    private java.lang.String chain;
    /**
     * the token, `0x` + 40 hex
     */
    private java.lang.String token;
    /**
     * the payment KEM version (1: the shared one)
     */
    private long version;
    /**
     * the request's index; none: one above every index of the version issued here or used by a scanned note (a PQZ pool's also
     * above every one the UA published)
     */
    private java.lang.Integer k;
    /**
     * dedicates `version` to `token`. Each entry is another chain's token the version is dedicated to as well, chosen by the
     * user (one key on every chain links them; ZAP-0087); empty: this token alone, the only form a PQZ pool takes
     * (PQP-0126). None: no new dedication
     */
    private java.util.List<AnonDedication> dedicate;
    /**
     * a published request that names no key (`kemPkHash` zero): a payment made on it can be undeliverable (ZAP-0054)
     */
    private boolean unnamedKey;
    /**
     * a late dedication without the republication of the token's request: payers by UA then keep the old version
     */
    private boolean noRepublication;
    /**
     * the native payer of the registry writes (no gateway takes them); none: `SubmitPathNone` once one is due
     */
    private KeyRef payer;
    /**
     * an off-chain request that offers a payout to the UA's PQZ account, amounts hidden: its current keys go with it
     * (PQP-0092). A PQZ pool's alone: `Argument` on another, and on a published request
     */
    private boolean hiddenPayout;

    public AnonReceiveRequest(
        java.lang.String seed, 
        KeyRef key, 
        java.lang.String chain, 
        java.lang.String token, 
        long version, 
        java.lang.Integer k, 
        java.util.List<AnonDedication> dedicate, 
        boolean unnamedKey, 
        boolean noRepublication, 
        KeyRef payer, 
        boolean hiddenPayout
    ) {
        
        this.seed = seed;
        
        this.key = key;
        
        this.chain = chain;
        
        this.token = token;
        
        this.version = version;
        
        this.k = k;
        
        this.dedicate = dedicate;
        
        this.unnamedKey = unnamedKey;
        
        this.noRepublication = noRepublication;
        
        this.payer = payer;
        
        this.hiddenPayout = hiddenPayout;
    }
    
    public java.lang.String seed() {
        return this.seed;
    }
    
    public KeyRef key() {
        return this.key;
    }
    
    public java.lang.String chain() {
        return this.chain;
    }
    
    public java.lang.String token() {
        return this.token;
    }
    
    public long version() {
        return this.version;
    }
    
    public java.lang.Integer k() {
        return this.k;
    }
    
    public java.util.List<AnonDedication> dedicate() {
        return this.dedicate;
    }
    
    public boolean unnamedKey() {
        return this.unnamedKey;
    }
    
    public boolean noRepublication() {
        return this.noRepublication;
    }
    
    public KeyRef payer() {
        return this.payer;
    }
    
    public boolean hiddenPayout() {
        return this.hiddenPayout;
    }
    public void setSeed(java.lang.String seed) {
        this.seed = seed;
    }
    public void setKey(KeyRef key) {
        this.key = key;
    }
    public void setChain(java.lang.String chain) {
        this.chain = chain;
    }
    public void setToken(java.lang.String token) {
        this.token = token;
    }
    public void setVersion(long version) {
        this.version = version;
    }
    public void setK(java.lang.Integer k) {
        this.k = k;
    }
    public void setDedicate(java.util.List<AnonDedication> dedicate) {
        this.dedicate = dedicate;
    }
    public void setUnnamedKey(boolean unnamedKey) {
        this.unnamedKey = unnamedKey;
    }
    public void setNoRepublication(boolean noRepublication) {
        this.noRepublication = noRepublication;
    }
    public void setPayer(KeyRef payer) {
        this.payer = payer;
    }
    public void setHiddenPayout(boolean hiddenPayout) {
        this.hiddenPayout = hiddenPayout;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof AnonReceiveRequest) {
            AnonReceiveRequest t = (AnonReceiveRequest) other;
            return (
              java.util.Objects.equals(seed, t.seed) && 
              
              java.util.Objects.equals(key, t.key) && 
              
              java.util.Objects.equals(chain, t.chain) && 
              
              java.util.Objects.equals(token, t.token) && 
              
              version == t.version && 
              
              java.util.Objects.equals(k, t.k) && 
              
              java.util.Objects.equals(dedicate, t.dedicate) && 
              
              unnamedKey == t.unnamedKey && 
              
              noRepublication == t.noRepublication && 
              
              java.util.Objects.equals(payer, t.payer) && 
              
              hiddenPayout == t.hiddenPayout
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(seed);
        result = 31 * result + java.util.Objects.hashCode(key);
        result = 31 * result + java.util.Objects.hashCode(chain);
        result = 31 * result + java.util.Objects.hashCode(token);
        result = 31 * result + java.lang.Long.hashCode(version);
        result = 31 * result + java.util.Objects.hashCode(k);
        result = 31 * result + java.util.Objects.hashCode(dedicate);
        result = 31 * result + java.lang.Boolean.hashCode(unnamedKey);
        result = 31 * result + java.lang.Boolean.hashCode(noRepublication);
        result = 31 * result + java.util.Objects.hashCode(payer);
        result = 31 * result + java.lang.Boolean.hashCode(hiddenPayout);
        return result;
    }

    
    
    

}


