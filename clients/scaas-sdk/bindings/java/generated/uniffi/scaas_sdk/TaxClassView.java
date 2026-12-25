package uniffi.scaas_sdk;

/**
 * A tax class of a token with its words in force (PTX-0003), as a wallet shows it: rates in ppm, amounts in shielded units.
 */
public class TaxClassView {
    private byte id;
    private boolean retired;
    private int rateMinPpm;
    private long floor;
    private int rateMaxPpm;
    private long cap;

    public TaxClassView(
        byte id, 
        boolean retired, 
        int rateMinPpm, 
        long floor, 
        int rateMaxPpm, 
        long cap
    ) {
        
        this.id = id;
        
        this.retired = retired;
        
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
        result = 31 * result + java.lang.Integer.hashCode(rateMinPpm);
        result = 31 * result + java.lang.Long.hashCode(floor);
        result = 31 * result + java.lang.Integer.hashCode(rateMaxPpm);
        result = 31 * result + java.lang.Long.hashCode(cap);
        return result;
    }

    
    
    

}


