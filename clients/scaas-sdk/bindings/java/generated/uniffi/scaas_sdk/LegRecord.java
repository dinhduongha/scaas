package uniffi.scaas_sdk;

/**
 * An underlying's leg of a wrapped token (`legOf(underlying)`).
 */
public class LegRecord {
    /**
     * decimal
     */
    private java.lang.String num;
    private java.lang.String den;
    private java.lang.String reserve;
    private byte decimals;
    /**
     * false for good once a guardian disabled it
     */
    private boolean wrapEnabled;
    /**
     * the reason it was disabled with; `None`: none given, or not disabled
     */
    private java.lang.String disableReason;

    public LegRecord(
        java.lang.String num, 
        java.lang.String den, 
        java.lang.String reserve, 
        byte decimals, 
        boolean wrapEnabled, 
        java.lang.String disableReason
    ) {
        
        this.num = num;
        
        this.den = den;
        
        this.reserve = reserve;
        
        this.decimals = decimals;
        
        this.wrapEnabled = wrapEnabled;
        
        this.disableReason = disableReason;
    }
    
    public java.lang.String num() {
        return this.num;
    }
    
    public java.lang.String den() {
        return this.den;
    }
    
    public java.lang.String reserve() {
        return this.reserve;
    }
    
    public byte decimals() {
        return this.decimals;
    }
    
    public boolean wrapEnabled() {
        return this.wrapEnabled;
    }
    
    public java.lang.String disableReason() {
        return this.disableReason;
    }
    public void setNum(java.lang.String num) {
        this.num = num;
    }
    public void setDen(java.lang.String den) {
        this.den = den;
    }
    public void setReserve(java.lang.String reserve) {
        this.reserve = reserve;
    }
    public void setDecimals(byte decimals) {
        this.decimals = decimals;
    }
    public void setWrapEnabled(boolean wrapEnabled) {
        this.wrapEnabled = wrapEnabled;
    }
    public void setDisableReason(java.lang.String disableReason) {
        this.disableReason = disableReason;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof LegRecord) {
            LegRecord t = (LegRecord) other;
            return (
              java.util.Objects.equals(num, t.num) && 
              
              java.util.Objects.equals(den, t.den) && 
              
              java.util.Objects.equals(reserve, t.reserve) && 
              
              decimals == t.decimals && 
              
              wrapEnabled == t.wrapEnabled && 
              
              java.util.Objects.equals(disableReason, t.disableReason)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(num);
        result = 31 * result + java.util.Objects.hashCode(den);
        result = 31 * result + java.util.Objects.hashCode(reserve);
        result = 31 * result + java.lang.Byte.hashCode(decimals);
        result = 31 * result + java.lang.Boolean.hashCode(wrapEnabled);
        result = 31 * result + java.util.Objects.hashCode(disableReason);
        return result;
    }

    
    
    

}


