package uniffi.scaas_sdk;

/**
 * The payment's reference. Its commitment goes on chain with a fresh salt; the salt and the number are in the review as
 * `reference.salt` and `reference.payNo`, for the seller, and nowhere on chain.
 */
public class PqzTaxReference {
    /**
     * `payNo`, `0x` + 64 hex; `None`: 0, or the invoice's
     */
    private java.lang.String payNo;
    private PqzTaxSeal seal;
    /**
     * no reference at all, which the chain shows as such
     */
    private boolean without;

    public PqzTaxReference(
        java.lang.String payNo, 
        PqzTaxSeal seal, 
        boolean without
    ) {
        
        this.payNo = payNo;
        
        this.seal = seal;
        
        this.without = without;
    }
    
    public java.lang.String payNo() {
        return this.payNo;
    }
    
    public PqzTaxSeal seal() {
        return this.seal;
    }
    
    public boolean without() {
        return this.without;
    }
    public void setPayNo(java.lang.String payNo) {
        this.payNo = payNo;
    }
    public void setSeal(PqzTaxSeal seal) {
        this.seal = seal;
    }
    public void setWithout(boolean without) {
        this.without = without;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof PqzTaxReference) {
            PqzTaxReference t = (PqzTaxReference) other;
            return (
              java.util.Objects.equals(payNo, t.payNo) && 
              
              java.util.Objects.equals(seal, t.seal) && 
              
              without == t.without
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(payNo);
        result = 31 * result + java.util.Objects.hashCode(seal);
        result = 31 * result + java.lang.Boolean.hashCode(without);
        return result;
    }

    
    
    

}


