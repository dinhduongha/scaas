package uniffi.scaas_sdk;

/**
 * A credit against an invoice. The seller delivers on `paid` alone.
 */
public class ZetherTaxMatch {
    private boolean net;
    private boolean _class;
    /**
     * the words of the landing match the tax the invoice states; true where it states none
     */
    private boolean tax;
    private boolean reference;
    private boolean paid;

    public ZetherTaxMatch(
        boolean net, 
        boolean _class, 
        boolean tax, 
        boolean reference, 
        boolean paid
    ) {
        
        this.net = net;
        
        this._class = _class;
        
        this.tax = tax;
        
        this.reference = reference;
        
        this.paid = paid;
    }
    
    public boolean net() {
        return this.net;
    }
    
    public boolean _class() {
        return this._class;
    }
    
    public boolean tax() {
        return this.tax;
    }
    
    public boolean reference() {
        return this.reference;
    }
    
    public boolean paid() {
        return this.paid;
    }
    public void setNet(boolean net) {
        this.net = net;
    }
    public void setClass(boolean _class) {
        this._class = _class;
    }
    public void setTax(boolean tax) {
        this.tax = tax;
    }
    public void setReference(boolean reference) {
        this.reference = reference;
    }
    public void setPaid(boolean paid) {
        this.paid = paid;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof ZetherTaxMatch) {
            ZetherTaxMatch t = (ZetherTaxMatch) other;
            return (
              net == t.net && 
              
              _class == t._class && 
              
              tax == t.tax && 
              
              reference == t.reference && 
              
              paid == t.paid
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.lang.Boolean.hashCode(net);
        result = 31 * result + java.lang.Boolean.hashCode(_class);
        result = 31 * result + java.lang.Boolean.hashCode(tax);
        result = 31 * result + java.lang.Boolean.hashCode(reference);
        result = 31 * result + java.lang.Boolean.hashCode(paid);
        return result;
    }

    
    
    

}


