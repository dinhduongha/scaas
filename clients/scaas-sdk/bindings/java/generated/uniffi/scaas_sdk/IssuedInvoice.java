package uniffi.scaas_sdk;

/**
 * An invoice as its seller hands it over. Whoever pays it checks it: nothing here says that `signed` is good.
 */
public class IssuedInvoice {
    private TaxInvoice invoice;
    /**
     * `None`: not signed
     */
    private InvoiceSigned signed;

    public IssuedInvoice(
        TaxInvoice invoice, 
        InvoiceSigned signed
    ) {
        
        this.invoice = invoice;
        
        this.signed = signed;
    }
    
    public TaxInvoice invoice() {
        return this.invoice;
    }
    
    public InvoiceSigned signed() {
        return this.signed;
    }
    public void setInvoice(TaxInvoice invoice) {
        this.invoice = invoice;
    }
    public void setSigned(InvoiceSigned signed) {
        this.signed = signed;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof IssuedInvoice) {
            IssuedInvoice t = (IssuedInvoice) other;
            return (
              java.util.Objects.equals(invoice, t.invoice) && 
              
              java.util.Objects.equals(signed, t.signed)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(invoice);
        result = 31 * result + java.util.Objects.hashCode(signed);
        return result;
    }

    
    
    

}


