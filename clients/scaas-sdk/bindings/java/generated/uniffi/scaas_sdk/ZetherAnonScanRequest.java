package uniffi.scaas_sdk;

/**
 * A scan or a notes read of one pool on a spend handle.
 */
public class ZetherAnonScanRequest {
    /**
     * the open set (a seed's main set or a hidden set of this session)
     */
    private java.lang.String seed;
    /**
     * the UA whose pool notes these are, `0x` + 64 hex
     */
    private java.lang.String ua;
    private java.lang.String chain;
    /**
     * the Zether token, `0x` + 40 hex
     */
    private java.lang.String token;
    /**
     * the wallet's Zether account whose UA is `ua` (ZAP-0053 (1), (3)): its key reads the own hidden deposits' values
     * and the received hidden credits; none: no own transfer to the sink is matched (no own hidden deposit is found) and
     * no credit is read
     */
    private java.lang.Integer account;
    /**
     * the device's discrete-log table and bound for those amounts, as `zether_balance`'s (none: the prover's); a device
     * with no memory for the table refuses the scan (`InternalFault`): give a smaller one
     */
    private java.lang.Integer tableBits;
    private java.lang.Integer boundBits;
    /**
     * under `NAMED_ASP`: posted roots' lists; those of a window root are kept for the next scans, so each is handed once
     */
    private ZetherAnonAspLists asp;

    public ZetherAnonScanRequest(
        java.lang.String seed, 
        java.lang.String ua, 
        java.lang.String chain, 
        java.lang.String token, 
        java.lang.Integer account, 
        java.lang.Integer tableBits, 
        java.lang.Integer boundBits, 
        ZetherAnonAspLists asp
    ) {
        
        this.seed = seed;
        
        this.ua = ua;
        
        this.chain = chain;
        
        this.token = token;
        
        this.account = account;
        
        this.tableBits = tableBits;
        
        this.boundBits = boundBits;
        
        this.asp = asp;
    }
    
    public java.lang.String seed() {
        return this.seed;
    }
    
    public java.lang.String ua() {
        return this.ua;
    }
    
    public java.lang.String chain() {
        return this.chain;
    }
    
    public java.lang.String token() {
        return this.token;
    }
    
    public java.lang.Integer account() {
        return this.account;
    }
    
    public java.lang.Integer tableBits() {
        return this.tableBits;
    }
    
    public java.lang.Integer boundBits() {
        return this.boundBits;
    }
    
    public ZetherAnonAspLists asp() {
        return this.asp;
    }
    public void setSeed(java.lang.String seed) {
        this.seed = seed;
    }
    public void setUa(java.lang.String ua) {
        this.ua = ua;
    }
    public void setChain(java.lang.String chain) {
        this.chain = chain;
    }
    public void setToken(java.lang.String token) {
        this.token = token;
    }
    public void setAccount(java.lang.Integer account) {
        this.account = account;
    }
    public void setTableBits(java.lang.Integer tableBits) {
        this.tableBits = tableBits;
    }
    public void setBoundBits(java.lang.Integer boundBits) {
        this.boundBits = boundBits;
    }
    public void setAsp(ZetherAnonAspLists asp) {
        this.asp = asp;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof ZetherAnonScanRequest) {
            ZetherAnonScanRequest t = (ZetherAnonScanRequest) other;
            return (
              java.util.Objects.equals(seed, t.seed) && 
              
              java.util.Objects.equals(ua, t.ua) && 
              
              java.util.Objects.equals(chain, t.chain) && 
              
              java.util.Objects.equals(token, t.token) && 
              
              java.util.Objects.equals(account, t.account) && 
              
              java.util.Objects.equals(tableBits, t.tableBits) && 
              
              java.util.Objects.equals(boundBits, t.boundBits) && 
              
              java.util.Objects.equals(asp, t.asp)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(seed);
        result = 31 * result + java.util.Objects.hashCode(ua);
        result = 31 * result + java.util.Objects.hashCode(chain);
        result = 31 * result + java.util.Objects.hashCode(token);
        result = 31 * result + java.util.Objects.hashCode(account);
        result = 31 * result + java.util.Objects.hashCode(tableBits);
        result = 31 * result + java.util.Objects.hashCode(boundBits);
        result = 31 * result + java.util.Objects.hashCode(asp);
        return result;
    }

    
    
    

}


