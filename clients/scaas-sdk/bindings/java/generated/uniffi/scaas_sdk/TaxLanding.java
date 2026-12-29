package uniffi.scaas_sdk;

/**
 * The words a landed taxed payment was held to (PFS-0011, PFS-0012), read from state by the versions its record keeps: what
 * was in force in its own block, whatever changed since. Every amount is in shielded units, the public fee too.
 */
public class TaxLanding {
    /**
     * the class's words; `retired` is false: it was not when the payment landed
     */
    private TaxClassView terms;
    /**
     * the least net amount
     */
    private long minAmt;
    /**
     * a hidden fee's least rate and least amount; 0 and 0 without a hidden fee
     */
    private int feeRateMinPpm;
    private long feeFloor;
    /**
     * the public fee as its statement holds it, decimal, in shielded units: the token pays `fee * shieldScale` public base units
     */
    private java.lang.String fee;

    public TaxLanding(
        TaxClassView terms, 
        long minAmt, 
        int feeRateMinPpm, 
        long feeFloor, 
        java.lang.String fee
    ) {
        
        this.terms = terms;
        
        this.minAmt = minAmt;
        
        this.feeRateMinPpm = feeRateMinPpm;
        
        this.feeFloor = feeFloor;
        
        this.fee = fee;
    }
    
    public TaxClassView terms() {
        return this.terms;
    }
    
    public long minAmt() {
        return this.minAmt;
    }
    
    public int feeRateMinPpm() {
        return this.feeRateMinPpm;
    }
    
    public long feeFloor() {
        return this.feeFloor;
    }
    
    public java.lang.String fee() {
        return this.fee;
    }
    public void setTerms(TaxClassView terms) {
        this.terms = terms;
    }
    public void setMinAmt(long minAmt) {
        this.minAmt = minAmt;
    }
    public void setFeeRateMinPpm(int feeRateMinPpm) {
        this.feeRateMinPpm = feeRateMinPpm;
    }
    public void setFeeFloor(long feeFloor) {
        this.feeFloor = feeFloor;
    }
    public void setFee(java.lang.String fee) {
        this.fee = fee;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof TaxLanding) {
            TaxLanding t = (TaxLanding) other;
            return (
              java.util.Objects.equals(terms, t.terms) && 
              
              minAmt == t.minAmt && 
              
              feeRateMinPpm == t.feeRateMinPpm && 
              
              feeFloor == t.feeFloor && 
              
              java.util.Objects.equals(fee, t.fee)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(terms);
        result = 31 * result + java.lang.Long.hashCode(minAmt);
        result = 31 * result + java.lang.Integer.hashCode(feeRateMinPpm);
        result = 31 * result + java.lang.Long.hashCode(feeFloor);
        result = 31 * result + java.util.Objects.hashCode(fee);
        return result;
    }

    
    
    

}


