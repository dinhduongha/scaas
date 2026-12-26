package uniffi.scaas_sdk;

/**
 * The payment's reference. Its commitment goes on chain with a fresh salt, one for every try of the payment; the salt and the
 * number are in the review as `reference.salt` and `reference.payNo`, for the seller, and nowhere on chain.
 */
public class ZetherTaxReference {
    /**
     * `payNo`, `0x` + 64 hex; `None`: 0, or the invoice's
     */
    private java.lang.String payNo;
    private ZetherTaxSeal seal;
    /**
     * no reference at all, which the chain shows as such
     */
    private boolean without;

    public ZetherTaxReference(
        java.lang.String payNo, 
        ZetherTaxSeal seal, 
        boolean without
    ) {
        
        this.payNo = payNo;
        
        this.seal = seal;
        
        this.without = without;
    }
    
    public java.lang.String payNo() {
        return this.payNo;
    }
    
    public ZetherTaxSeal seal() {
        return this.seal;
    }
    
    public boolean without() {
        return this.without;
    }
    public void setPayNo(java.lang.String payNo) {
        this.payNo = payNo;
    }
    public void setSeal(ZetherTaxSeal seal) {
        this.seal = seal;
    }
    public void setWithout(boolean without) {
        this.without = without;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof ZetherTaxReference) {
            ZetherTaxReference t = (ZetherTaxReference) other;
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


