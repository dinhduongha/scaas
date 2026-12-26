package uniffi.scaas_sdk;

/**
 * A tax class of a token with its words in force (PTX-0003), as a wallet shows it: rates in ppm, amounts in shielded units.
 */
public class TaxClassView {
    private byte id;
    private boolean retired;
    /**
     * the mode the issuer set (1 T1 an exact rate, 2 T2 within two rates, 3 T3 above an amount); `None`: read from a landed
     * payment, whose call carries the words alone
     */
    private java.lang.Byte mode;
    private int rateMinPpm;
    private long floor;
    private int rateMaxPpm;
    private long cap;

    public TaxClassView(
        byte id, 
        boolean retired, 
        java.lang.Byte mode, 
        int rateMinPpm, 
        long floor, 
        int rateMaxPpm, 
        long cap
    ) {
        
        this.id = id;
        
        this.retired = retired;
        
        this.mode = mode;
        
        this.rateMinPpm = rateMinPpm;
        
        this.floor = floor;
        
        this.rateMaxPpm = rateMaxPpm;
        
        this.cap = cap;
    }
    
    public byte id() {
        return this.id;
    }
    
    public boolean retired() {
        return this.retired;
    }
    
    public java.lang.Byte mode() {
        return this.mode;
    }
    
    public int rateMinPpm() {
        return this.rateMinPpm;
    }
    
    public long floor() {
        return this.floor;
    }
    
    public int rateMaxPpm() {
        return this.rateMaxPpm;
    }
    
    public long cap() {
        return this.cap;
    }
    public void setId(byte id) {
        this.id = id;
    }
    public void setRetired(boolean retired) {
        this.retired = retired;
    }
    public void setMode(java.lang.Byte mode) {
        this.mode = mode;
    }
    public void setRateMinPpm(int rateMinPpm) {
        this.rateMinPpm = rateMinPpm;
    }
    public void setFloor(long floor) {
        this.floor = floor;
    }
    public void setRateMaxPpm(int rateMaxPpm) {
        this.rateMaxPpm = rateMaxPpm;
    }
    public void setCap(long cap) {
        this.cap = cap;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof TaxClassView) {
            TaxClassView t = (TaxClassView) other;
            return (
              id == t.id && 
              
              retired == t.retired && 
              
              java.util.Objects.equals(mode, t.mode) && 
              
              rateMinPpm == t.rateMinPpm && 
              
              floor == t.floor && 
              
              rateMaxPpm == t.rateMaxPpm && 
              
              cap == t.cap
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.lang.Byte.hashCode(id);
        result = 31 * result + java.lang.Boolean.hashCode(retired);
        result = 31 * result + java.util.Objects.hashCode(mode);
        result = 31 * result + java.lang.Integer.hashCode(rateMinPpm);
        result = 31 * result + java.lang.Long.hashCode(floor);
        result = 31 * result + java.lang.Integer.hashCode(rateMaxPpm);
        result = 31 * result + java.lang.Long.hashCode(cap);
        return result;
    }

    
    
    

}


