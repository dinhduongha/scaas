package uniffi.scaas_sdk;

/**
 * What a seller's invoice meant: the net it states, in shielded units, the class it sells under, the tax it states as a rate or
 * as an amount in shielded units, or neither, and the reference it gave.
 */
public class ZetherTaxMeant {
    private java.lang.String net;
    private byte _class;
    private java.lang.Integer taxRatePpm;
    private java.lang.String taxAmount;
    private InvoiceReference reference;

    public ZetherTaxMeant(
        java.lang.String net, 
        byte _class, 
        java.lang.Integer taxRatePpm, 
        java.lang.String taxAmount, 
        InvoiceReference reference
    ) {
        
        this.net = net;
        
        this._class = _class;
        
        this.taxRatePpm = taxRatePpm;
        
        this.taxAmount = taxAmount;
        
        this.reference = reference;
    }
    
    public java.lang.String net() {
        return this.net;
    }
    
    public byte _class() {
        return this._class;
    }
    
    public java.lang.Integer taxRatePpm() {
        return this.taxRatePpm;
    }
    
    public java.lang.String taxAmount() {
        return this.taxAmount;
    }
    
    public InvoiceReference reference() {
        return this.reference;
    }
    public void setNet(java.lang.String net) {
        this.net = net;
    }
    public void setClass(byte _class) {
        this._class = _class;
    }
    public void setTaxRatePpm(java.lang.Integer taxRatePpm) {
        this.taxRatePpm = taxRatePpm;
    }
    public void setTaxAmount(java.lang.String taxAmount) {
        this.taxAmount = taxAmount;
    }
    public void setReference(InvoiceReference reference) {
        this.reference = reference;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof ZetherTaxMeant) {
            ZetherTaxMeant t = (ZetherTaxMeant) other;
            return (
              java.util.Objects.equals(net, t.net) && 
              
              _class == t._class && 
              
              java.util.Objects.equals(taxRatePpm, t.taxRatePpm) && 
              
              java.util.Objects.equals(taxAmount, t.taxAmount) && 
              
              java.util.Objects.equals(reference, t.reference)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(net);
        result = 31 * result + java.lang.Byte.hashCode(_class);
        result = 31 * result + java.util.Objects.hashCode(taxRatePpm);
        result = 31 * result + java.util.Objects.hashCode(taxAmount);
        result = 31 * result + java.util.Objects.hashCode(reference);
        return result;
    }

    
    
    

}


