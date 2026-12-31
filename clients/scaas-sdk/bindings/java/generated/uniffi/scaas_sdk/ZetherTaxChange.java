package uniffi.scaas_sdk;

/**
 * One value of a payment's build read that is no longer what it was.
 */
public class ZetherTaxChange {
    /**
     * `classes`, `min_amt`, `fee_rate_lo`, `fee_floor`, `tax_account`, `auditor`, `second_auditor`, …, or `auditor <ua>`, `key <ua>`, `payment key <ua>`
     */
    private java.lang.String item;
    /**
     * `-`: not held before
     */
    private java.lang.String was;
    private java.lang.String now;

    public ZetherTaxChange(
        java.lang.String item, 
        java.lang.String was, 
        java.lang.String now
    ) {
        
        this.item = item;
        
        this.was = was;
        
        this.now = now;
    }
    
    public java.lang.String item() {
        return this.item;
    }
    
    public java.lang.String was() {
        return this.was;
    }
    
    public java.lang.String now() {
        return this.now;
    }
    public void setItem(java.lang.String item) {
        this.item = item;
    }
    public void setWas(java.lang.String was) {
        this.was = was;
    }
    public void setNow(java.lang.String now) {
        this.now = now;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof ZetherTaxChange) {
            ZetherTaxChange t = (ZetherTaxChange) other;
            return (
              java.util.Objects.equals(item, t.item) && 
              
              java.util.Objects.equals(was, t.was) && 
              
              java.util.Objects.equals(now, t.now)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(item);
        result = 31 * result + java.util.Objects.hashCode(was);
        result = 31 * result + java.util.Objects.hashCode(now);
        return result;
    }

    
    
    

}


