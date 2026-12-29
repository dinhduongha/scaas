package uniffi.scaas_sdk;

/**
 * An issued invoice after the check of its signature (the payment request format's own, by the seller's UA).
 */
public class CheckedInvoice {
    private TaxInvoice invoice;
    /**
     * the payee signed these fields; `false`: no signature. A wrong one is refused, never told here
     */
    private boolean signed;

    public CheckedInvoice(
        TaxInvoice invoice, 
        boolean signed
    ) {
        
        this.invoice = invoice;
        
        this.signed = signed;
    }
    
    public TaxInvoice invoice() {
        return this.invoice;
    }
    
    public boolean signed() {
        return this.signed;
    }
    public void setInvoice(TaxInvoice invoice) {
        this.invoice = invoice;
    }
    public void setSigned(boolean signed) {
        this.signed = signed;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof CheckedInvoice) {
            CheckedInvoice t = (CheckedInvoice) other;
            return (
              java.util.Objects.equals(invoice, t.invoice) && 
              
              signed == t.signed
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(invoice);
        result = 31 * result + java.lang.Boolean.hashCode(signed);
        return result;
    }

    
    
    

}


