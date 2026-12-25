package uniffi.scaas_sdk;

/**
 * What the seller's own key opened of the payment, in shielded units.
 */
public class TaxOpened {
    private long net;
    /**
     * on a token with the opening alone
     */
    private java.lang.Long tax;

    public TaxOpened(
        long net, 
        java.lang.Long tax
    ) {
        
        this.net = net;
        
        this.tax = tax;
    }
    
    public long net() {
        return this.net;
    }
    
    public java.lang.Long tax() {
        return this.tax;
    }
    public void setNet(long net) {
        this.net = net;
    }
    public void setTax(java.lang.Long tax) {
        this.tax = tax;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof TaxOpened) {
            TaxOpened t = (TaxOpened) other;
            return (
              net == t.net && 
              
              java.util.Objects.equals(tax, t.tax)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.lang.Long.hashCode(net);
        result = 31 * result + java.util.Objects.hashCode(tax);
        return result;
    }

    
    
    

}


