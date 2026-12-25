package uniffi.scaas_sdk;

/**
 * The payment an invoice and a choice name, in shielded units.
 */
public class InvoicePayment {
    private java.lang.String payee;
    private long net;
    /**
     * `None`: an untaxed payment was chosen
     */
    private java.lang.Byte _class;
    private long tax;
    /**
     * the reference's commitment, `None` for an invoice without one and for an untaxed payment
     */
    private java.lang.String payId;
    private boolean signed;

    public InvoicePayment(
        java.lang.String payee, 
        long net, 
        java.lang.Byte _class, 
        long tax, 
        java.lang.String payId, 
        boolean signed
    ) {
        
        this.payee = payee;
        
        this.net = net;
        
        this._class = _class;
        
        this.tax = tax;
        
        this.payId = payId;
        
        this.signed = signed;
    }
    
    public java.lang.String payee() {
        return this.payee;
    }
    
    public long net() {
        return this.net;
    }
    
    public java.lang.Byte _class() {
        return this._class;
    }
    
    public long tax() {
        return this.tax;
    }
    
    public java.lang.String payId() {
        return this.payId;
    }
    
    public boolean signed() {
        return this.signed;
    }
    public void setPayee(java.lang.String payee) {
        this.payee = payee;
    }
    public void setNet(long net) {
        this.net = net;
    }
    public void setClass(java.lang.Byte _class) {
        this._class = _class;
    }
    public void setTax(long tax) {
        this.tax = tax;
    }
    public void setPayId(java.lang.String payId) {
        this.payId = payId;
    }
    public void setSigned(boolean signed) {
        this.signed = signed;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof InvoicePayment) {
            InvoicePayment t = (InvoicePayment) other;
            return (
              java.util.Objects.equals(payee, t.payee) && 
              
              net == t.net && 
              
              java.util.Objects.equals(_class, t._class) && 
              
              tax == t.tax && 
              
              java.util.Objects.equals(payId, t.payId) && 
              
              signed == t.signed
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(payee);
        result = 31 * result + java.lang.Long.hashCode(net);
        result = 31 * result + java.util.Objects.hashCode(_class);
        result = 31 * result + java.lang.Long.hashCode(tax);
        result = 31 * result + java.util.Objects.hashCode(payId);
        result = 31 * result + java.lang.Boolean.hashCode(signed);
        return result;
    }

    
    
    

}


