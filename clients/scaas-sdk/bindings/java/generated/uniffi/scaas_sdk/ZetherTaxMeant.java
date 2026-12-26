package uniffi.scaas_sdk;

/**
 * What a seller's invoice meant: the net it states, in shielded units, the class it sells under, the reference it gave.
 */
public class ZetherTaxMeant {
    private java.lang.String net;
    private byte _class;
    private InvoiceReference reference;

    public ZetherTaxMeant(
        java.lang.String net, 
        byte _class, 
        InvoiceReference reference
    ) {
        
        this.net = net;
        
        this._class = _class;
        
        this.reference = reference;
    }
    
    public java.lang.String net() {
        return this.net;
    }
    
    public byte _class() {
        return this._class;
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
        result = 31 * result + java.util.Objects.hashCode(reference);
        return result;
    }

    
    
    

}


