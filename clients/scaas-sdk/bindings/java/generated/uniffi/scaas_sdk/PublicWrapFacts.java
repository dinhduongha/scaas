package uniffi.scaas_sdk;

/**
 * What a wallet shows of one wrap before it moves value into it (PWR-0015), read from the token and the factory.
 */
public class PublicWrapFacts {
    private java.lang.String wrap;
    private WrapKind wrapKind;
    private byte d;
    /**
     * always shown, never only its symbol
     */
    private java.lang.String underlying;
    /**
     * "public wrap" only when `infoOf(wrap).creatorId` is the public creator on the chain profile's factory; never from a name
     */
    private java.lang.String label;
    /**
     * `infoOf(wrap).creatorId`, `0x` + 64 hex
     */
    private java.lang.String creatorId;
    private boolean adminZero;
    /**
     * `features()`, `0x` hex
     */
    private java.lang.String features;
    /**
     * the underlying's leg: `num` and `den` as read (a public wrap's is `1` and `10^(D − d)`), decimal
     */
    private java.lang.String rateNum;
    private java.lang.String rateDen;
    /**
     * whether the leg takes a wrap: false for good once a guardian disabled it
     */
    private boolean wrapEnabled;
    /**
     * the reason it was disabled with (PFS-0023); `None`: none given, or not disabled
     */
    private java.lang.String disableReason;
    /**
     * `rescueTo()`: a surplus on this wrap is swept by anyone to this address
     */
    private java.lang.String rescueTo;
    /**
     * `poolOn()`: the wrap's anonymity pool is on (PWR-0015's facts; review C-2 / E-4)
     */
    private boolean poolOn;
    private long version;
    /**
     * `isTokenDeprecated(kind, version)`
     */
    private boolean deprecated;
    /**
     * the confidential side is classical (the Zether wrap)
     */
    private boolean classical;
    private java.util.List<PublicWrapWarning> warnings;

    public PublicWrapFacts(
        java.lang.String wrap, 
        WrapKind wrapKind, 
        byte d, 
        java.lang.String underlying, 
        java.lang.String label, 
        java.lang.String creatorId, 
        boolean adminZero, 
        java.lang.String features, 
        java.lang.String rateNum, 
        java.lang.String rateDen, 
        boolean wrapEnabled, 
        java.lang.String disableReason, 
        java.lang.String rescueTo, 
        boolean poolOn, 
        long version, 
        boolean deprecated, 
        boolean classical, 
        java.util.List<PublicWrapWarning> warnings
    ) {
        
        this.wrap = wrap;
        
        this.wrapKind = wrapKind;
        
        this.d = d;
        
        this.underlying = underlying;
        
        this.label = label;
        
        this.creatorId = creatorId;
        
        this.adminZero = adminZero;
        
        this.features = features;
        
        this.rateNum = rateNum;
        
        this.rateDen = rateDen;
        
        this.wrapEnabled = wrapEnabled;
        
        this.disableReason = disableReason;
        
        this.rescueTo = rescueTo;
        
        this.poolOn = poolOn;
        
        this.version = version;
        
        this.deprecated = deprecated;
        
        this.classical = classical;
        
        this.warnings = warnings;
    }
    
    public java.lang.String wrap() {
        return this.wrap;
    }
    
    public WrapKind wrapKind() {
        return this.wrapKind;
    }
    
    public byte d() {
        return this.d;
    }
    
    public java.lang.String underlying() {
        return this.underlying;
    }
    
    public java.lang.String label() {
        return this.label;
    }
    
    public java.lang.String creatorId() {
        return this.creatorId;
    }
    
    public boolean adminZero() {
        return this.adminZero;
    }
    
    public java.lang.String features() {
        return this.features;
    }
    
    public java.lang.String rateNum() {
        return this.rateNum;
    }
    
    public java.lang.String rateDen() {
        return this.rateDen;
    }
    
    public boolean wrapEnabled() {
        return this.wrapEnabled;
    }
    
    public java.lang.String disableReason() {
        return this.disableReason;
    }
    
    public java.lang.String rescueTo() {
        return this.rescueTo;
    }
    
    public boolean poolOn() {
        return this.poolOn;
    }
    
    public long version() {
        return this.version;
    }
    
    public boolean deprecated() {
        return this.deprecated;
    }
    
    public boolean classical() {
        return this.classical;
    }
    
    public java.util.List<PublicWrapWarning> warnings() {
        return this.warnings;
    }
    public void setWrap(java.lang.String wrap) {
        this.wrap = wrap;
    }
    public void setWrapKind(WrapKind wrapKind) {
        this.wrapKind = wrapKind;
    }
    public void setD(byte d) {
        this.d = d;
    }
    public void setUnderlying(java.lang.String underlying) {
        this.underlying = underlying;
    }
    public void setLabel(java.lang.String label) {
        this.label = label;
    }
    public void setCreatorId(java.lang.String creatorId) {
        this.creatorId = creatorId;
    }
    public void setAdminZero(boolean adminZero) {
        this.adminZero = adminZero;
    }
    public void setFeatures(java.lang.String features) {
        this.features = features;
    }
    public void setRateNum(java.lang.String rateNum) {
        this.rateNum = rateNum;
    }
    public void setRateDen(java.lang.String rateDen) {
        this.rateDen = rateDen;
    }
    public void setWrapEnabled(boolean wrapEnabled) {
        this.wrapEnabled = wrapEnabled;
    }
    public void setDisableReason(java.lang.String disableReason) {
        this.disableReason = disableReason;
    }
    public void setRescueTo(java.lang.String rescueTo) {
        this.rescueTo = rescueTo;
    }
    public void setPoolOn(boolean poolOn) {
        this.poolOn = poolOn;
    }
    public void setVersion(long version) {
        this.version = version;
    }
    public void setDeprecated(boolean deprecated) {
        this.deprecated = deprecated;
    }
    public void setClassical(boolean classical) {
        this.classical = classical;
    }
    public void setWarnings(java.util.List<PublicWrapWarning> warnings) {
        this.warnings = warnings;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof PublicWrapFacts) {
            PublicWrapFacts t = (PublicWrapFacts) other;
            return (
              java.util.Objects.equals(wrap, t.wrap) && 
              
              java.util.Objects.equals(wrapKind, t.wrapKind) && 
              
              d == t.d && 
              
              java.util.Objects.equals(underlying, t.underlying) && 
              
              java.util.Objects.equals(label, t.label) && 
              
              java.util.Objects.equals(creatorId, t.creatorId) && 
              
              adminZero == t.adminZero && 
              
              java.util.Objects.equals(features, t.features) && 
              
              java.util.Objects.equals(rateNum, t.rateNum) && 
              
              java.util.Objects.equals(rateDen, t.rateDen) && 
              
              wrapEnabled == t.wrapEnabled && 
              
              java.util.Objects.equals(disableReason, t.disableReason) && 
              
              java.util.Objects.equals(rescueTo, t.rescueTo) && 
              
              poolOn == t.poolOn && 
              
              version == t.version && 
              
              deprecated == t.deprecated && 
              
              classical == t.classical && 
              
              java.util.Objects.equals(warnings, t.warnings)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(wrap);
        result = 31 * result + java.util.Objects.hashCode(wrapKind);
        result = 31 * result + java.lang.Byte.hashCode(d);
        result = 31 * result + java.util.Objects.hashCode(underlying);
        result = 31 * result + java.util.Objects.hashCode(label);
        result = 31 * result + java.util.Objects.hashCode(creatorId);
        result = 31 * result + java.lang.Boolean.hashCode(adminZero);
        result = 31 * result + java.util.Objects.hashCode(features);
        result = 31 * result + java.util.Objects.hashCode(rateNum);
        result = 31 * result + java.util.Objects.hashCode(rateDen);
        result = 31 * result + java.lang.Boolean.hashCode(wrapEnabled);
        result = 31 * result + java.util.Objects.hashCode(disableReason);
        result = 31 * result + java.util.Objects.hashCode(rescueTo);
        result = 31 * result + java.lang.Boolean.hashCode(poolOn);
        result = 31 * result + java.lang.Long.hashCode(version);
        result = 31 * result + java.lang.Boolean.hashCode(deprecated);
        result = 31 * result + java.lang.Boolean.hashCode(classical);
        result = 31 * result + java.util.Objects.hashCode(warnings);
        return result;
    }

    
    
    

}


