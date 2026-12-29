package uniffi.scaas_sdk;

/**
 * [`Wallet::public_wraps`]: the six places by name, the underlying's decimals, the pair `(wrap_kind, d)` the SDK names with its
 * reason, and the facts of each wrap there.
 */
public class PublicWraps {
    private java.lang.String underlying;
    private PublicWrapPlaces zether;
    private PublicWrapPlaces pqz;
    /**
     * `decimals()` of the underlying at the read's block; none: unreadable
     */
    private java.lang.Byte decimals;
    private WrapKind defaultKind;
    private byte defaultD;
    private java.lang.String defaultReason;
    private java.util.List<PublicWrapFacts> facts;

    public PublicWraps(
        java.lang.String underlying, 
        PublicWrapPlaces zether, 
        PublicWrapPlaces pqz, 
        java.lang.Byte decimals, 
        WrapKind defaultKind, 
        byte defaultD, 
        java.lang.String defaultReason, 
        java.util.List<PublicWrapFacts> facts
    ) {
        
        this.underlying = underlying;
        
        this.zether = zether;
        
        this.pqz = pqz;
        
        this.decimals = decimals;
        
        this.defaultKind = defaultKind;
        
        this.defaultD = defaultD;
        
        this.defaultReason = defaultReason;
        
        this.facts = facts;
    }
    
    public java.lang.String underlying() {
        return this.underlying;
    }
    
    public PublicWrapPlaces zether() {
        return this.zether;
    }
    
    public PublicWrapPlaces pqz() {
        return this.pqz;
    }
    
    public java.lang.Byte decimals() {
        return this.decimals;
    }
    
    public WrapKind defaultKind() {
        return this.defaultKind;
    }
    
    public byte defaultD() {
        return this.defaultD;
    }
    
    public java.lang.String defaultReason() {
        return this.defaultReason;
    }
    
    public java.util.List<PublicWrapFacts> facts() {
        return this.facts;
    }
    public void setUnderlying(java.lang.String underlying) {
        this.underlying = underlying;
    }
    public void setZether(PublicWrapPlaces zether) {
        this.zether = zether;
    }
    public void setPqz(PublicWrapPlaces pqz) {
        this.pqz = pqz;
    }
    public void setDecimals(java.lang.Byte decimals) {
        this.decimals = decimals;
    }
    public void setDefaultKind(WrapKind defaultKind) {
        this.defaultKind = defaultKind;
    }
    public void setDefaultD(byte defaultD) {
        this.defaultD = defaultD;
    }
    public void setDefaultReason(java.lang.String defaultReason) {
        this.defaultReason = defaultReason;
    }
    public void setFacts(java.util.List<PublicWrapFacts> facts) {
        this.facts = facts;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof PublicWraps) {
            PublicWraps t = (PublicWraps) other;
            return (
              java.util.Objects.equals(underlying, t.underlying) && 
              
              java.util.Objects.equals(zether, t.zether) && 
              
              java.util.Objects.equals(pqz, t.pqz) && 
              
              java.util.Objects.equals(decimals, t.decimals) && 
              
              java.util.Objects.equals(defaultKind, t.defaultKind) && 
              
              defaultD == t.defaultD && 
              
              java.util.Objects.equals(defaultReason, t.defaultReason) && 
              
              java.util.Objects.equals(facts, t.facts)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(underlying);
        result = 31 * result + java.util.Objects.hashCode(zether);
        result = 31 * result + java.util.Objects.hashCode(pqz);
        result = 31 * result + java.util.Objects.hashCode(decimals);
        result = 31 * result + java.util.Objects.hashCode(defaultKind);
        result = 31 * result + java.lang.Byte.hashCode(defaultD);
        result = 31 * result + java.util.Objects.hashCode(defaultReason);
        result = 31 * result + java.util.Objects.hashCode(facts);
        return result;
    }

    
    
    

}


