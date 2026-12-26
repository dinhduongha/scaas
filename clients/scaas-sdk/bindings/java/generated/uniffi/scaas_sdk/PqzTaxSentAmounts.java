package uniffi.scaas_sdk;

/**
 * What a payment's memo says it moved: decimal, in shielded units.
 */
public class PqzTaxSentAmounts {
    private java.lang.String net;
    private java.lang.String tax;
    private java.lang.String hiddenFee;

    public PqzTaxSentAmounts(
        java.lang.String net, 
        java.lang.String tax, 
        java.lang.String hiddenFee
    ) {
        
        this.net = net;
        
        this.tax = tax;
        
        this.hiddenFee = hiddenFee;
    }
    
    public java.lang.String net() {
        return this.net;
    }
    
    public java.lang.String tax() {
        return this.tax;
    }
    
    public java.lang.String hiddenFee() {
        return this.hiddenFee;
    }
    public void setNet(java.lang.String net) {
        this.net = net;
    }
    public void setTax(java.lang.String tax) {
        this.tax = tax;
    }
    public void setHiddenFee(java.lang.String hiddenFee) {
        this.hiddenFee = hiddenFee;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof PqzTaxSentAmounts) {
            PqzTaxSentAmounts t = (PqzTaxSentAmounts) other;
            return (
              java.util.Objects.equals(net, t.net) && 
              
              java.util.Objects.equals(tax, t.tax) && 
              
              java.util.Objects.equals(hiddenFee, t.hiddenFee)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(net);
        result = 31 * result + java.util.Objects.hashCode(tax);
        result = 31 * result + java.util.Objects.hashCode(hiddenFee);
        return result;
    }

    
    
    

}


