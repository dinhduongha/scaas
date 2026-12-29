package uniffi.scaas_sdk;

/**
 * What the buyer chose and confirmed.
 */
public class InvoiceChoice {
    /**
     * the price, decimal public base units; `None`: the invoice's
     */
    private java.lang.String price;
    private TaxChoice pay;
    /**
     * the person saw that the invoice is not signed and goes on
     */
    private boolean unsignedConfirmed;

    public InvoiceChoice(
        java.lang.String price, 
        TaxChoice pay, 
        boolean unsignedConfirmed
    ) {
        
        this.price = price;
        
        this.pay = pay;
        
        this.unsignedConfirmed = unsignedConfirmed;
    }
    
    public java.lang.String price() {
        return this.price;
    }
    
    public TaxChoice pay() {
        return this.pay;
    }
    
    public boolean unsignedConfirmed() {
        return this.unsignedConfirmed;
    }
    public void setPrice(java.lang.String price) {
        this.price = price;
    }
    public void setPay(TaxChoice pay) {
        this.pay = pay;
    }
    public void setUnsignedConfirmed(boolean unsignedConfirmed) {
        this.unsignedConfirmed = unsignedConfirmed;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof InvoiceChoice) {
            InvoiceChoice t = (InvoiceChoice) other;
            return (
              java.util.Objects.equals(price, t.price) && 
              
              java.util.Objects.equals(pay, t.pay) && 
              
              unsignedConfirmed == t.unsignedConfirmed
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(price);
        result = 31 * result + java.util.Objects.hashCode(pay);
        result = 31 * result + java.lang.Boolean.hashCode(unsignedConfirmed);
        return result;
    }

    
    
    

}


