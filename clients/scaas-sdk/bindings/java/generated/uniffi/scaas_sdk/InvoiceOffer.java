package uniffi.scaas_sdk;

/**
 * What to show of an invoice before the person chooses.
 */
public class InvoiceOffer {
    /**
     * the classes the invoice can be paid in, in the token's order
     */
    private java.util.List<TaxClassView> classes;
    /**
     * the invoice states no tax: an untaxed payment is a choice too
     */
    private boolean untaxed;
    /**
     * the invoice's price; editable unless `price_fixed`
     */
    private java.lang.String price;
    private boolean priceFixed;
    private boolean signed;

    public InvoiceOffer(
        java.util.List<TaxClassView> classes, 
        boolean untaxed, 
        java.lang.String price, 
        boolean priceFixed, 
        boolean signed
    ) {
        
        this.classes = classes;
        
        this.untaxed = untaxed;
        
        this.price = price;
        
        this.priceFixed = priceFixed;
        
        this.signed = signed;
    }
    
    public java.util.List<TaxClassView> classes() {
        return this.classes;
    }
    
    public boolean untaxed() {
        return this.untaxed;
    }
    
    public java.lang.String price() {
        return this.price;
    }
    
    public boolean priceFixed() {
        return this.priceFixed;
    }
    
    public boolean signed() {
        return this.signed;
    }
    public void setClasses(java.util.List<TaxClassView> classes) {
        this.classes = classes;
    }
    public void setUntaxed(boolean untaxed) {
        this.untaxed = untaxed;
    }
    public void setPrice(java.lang.String price) {
        this.price = price;
    }
    public void setPriceFixed(boolean priceFixed) {
        this.priceFixed = priceFixed;
    }
    public void setSigned(boolean signed) {
        this.signed = signed;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof InvoiceOffer) {
            InvoiceOffer t = (InvoiceOffer) other;
            return (
              java.util.Objects.equals(classes, t.classes) && 
              
              untaxed == t.untaxed && 
              
              java.util.Objects.equals(price, t.price) && 
              
              priceFixed == t.priceFixed && 
              
              signed == t.signed
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(classes);
        result = 31 * result + java.lang.Boolean.hashCode(untaxed);
        result = 31 * result + java.util.Objects.hashCode(price);
        result = 31 * result + java.lang.Boolean.hashCode(priceFixed);
        result = 31 * result + java.lang.Boolean.hashCode(signed);
        return result;
    }

    
    
    

}


