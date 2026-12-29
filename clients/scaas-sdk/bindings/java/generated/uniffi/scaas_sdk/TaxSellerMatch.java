package uniffi.scaas_sdk;

/**
 * The comparison, each value beside the invoice's.
 */
public class TaxSellerMatch {
    /**
     * the payment is the invoice's: nothing differs and everything the invoice states was compared
     */
    private boolean paid;
    private java.util.List<TaxDifference> differences;
    private java.lang.String payId;
    /**
     * the commitment of the invoice's reference
     */
    private java.lang.String invoicePayId;
    private java.lang.Long net;
    /**
     * the invoice's price in shielded units; `None` too where it is no whole number of them (a suggestion a buyer rounds)
     */
    private java.lang.Long invoiceNet;
    private byte taxClass;
    /**
     * that class under the words of the landing
     */
    private TaxClassView terms;
    private TaxKnown tax;
    /**
     * the tax the invoice asks of the net paid: its amount, or its rate of that net
     */
    private java.lang.Long invoiceTax;

    public TaxSellerMatch(
        boolean paid, 
        java.util.List<TaxDifference> differences, 
        java.lang.String payId, 
        java.lang.String invoicePayId, 
        java.lang.Long net, 
        java.lang.Long invoiceNet, 
        byte taxClass, 
        TaxClassView terms, 
        TaxKnown tax, 
        java.lang.Long invoiceTax
    ) {
        
        this.paid = paid;
        
        this.differences = differences;
        
        this.payId = payId;
        
        this.invoicePayId = invoicePayId;
        
        this.net = net;
        
        this.invoiceNet = invoiceNet;
        
        this.taxClass = taxClass;
        
        this.terms = terms;
        
        this.tax = tax;
        
        this.invoiceTax = invoiceTax;
    }
    
    public boolean paid() {
        return this.paid;
    }
    
    public java.util.List<TaxDifference> differences() {
        return this.differences;
    }
    
    public java.lang.String payId() {
        return this.payId;
    }
    
    public java.lang.String invoicePayId() {
        return this.invoicePayId;
    }
    
    public java.lang.Long net() {
        return this.net;
    }
    
    public java.lang.Long invoiceNet() {
        return this.invoiceNet;
    }
    
    public byte taxClass() {
        return this.taxClass;
    }
    
    public TaxClassView terms() {
        return this.terms;
    }
    
    public TaxKnown tax() {
        return this.tax;
    }
    
    public java.lang.Long invoiceTax() {
        return this.invoiceTax;
    }
    public void setPaid(boolean paid) {
        this.paid = paid;
    }
    public void setDifferences(java.util.List<TaxDifference> differences) {
        this.differences = differences;
    }
    public void setPayId(java.lang.String payId) {
        this.payId = payId;
    }
    public void setInvoicePayId(java.lang.String invoicePayId) {
        this.invoicePayId = invoicePayId;
    }
    public void setNet(java.lang.Long net) {
        this.net = net;
    }
    public void setInvoiceNet(java.lang.Long invoiceNet) {
        this.invoiceNet = invoiceNet;
    }
    public void setTaxClass(byte taxClass) {
        this.taxClass = taxClass;
    }
    public void setTerms(TaxClassView terms) {
        this.terms = terms;
    }
    public void setTax(TaxKnown tax) {
        this.tax = tax;
    }
    public void setInvoiceTax(java.lang.Long invoiceTax) {
        this.invoiceTax = invoiceTax;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof TaxSellerMatch) {
            TaxSellerMatch t = (TaxSellerMatch) other;
            return (
              paid == t.paid && 
              
              java.util.Objects.equals(differences, t.differences) && 
              
              java.util.Objects.equals(payId, t.payId) && 
              
              java.util.Objects.equals(invoicePayId, t.invoicePayId) && 
              
              java.util.Objects.equals(net, t.net) && 
              
              java.util.Objects.equals(invoiceNet, t.invoiceNet) && 
              
              taxClass == t.taxClass && 
              
              java.util.Objects.equals(terms, t.terms) && 
              
              java.util.Objects.equals(tax, t.tax) && 
              
              java.util.Objects.equals(invoiceTax, t.invoiceTax)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.lang.Boolean.hashCode(paid);
        result = 31 * result + java.util.Objects.hashCode(differences);
        result = 31 * result + java.util.Objects.hashCode(payId);
        result = 31 * result + java.util.Objects.hashCode(invoicePayId);
        result = 31 * result + java.util.Objects.hashCode(net);
        result = 31 * result + java.util.Objects.hashCode(invoiceNet);
        result = 31 * result + java.lang.Byte.hashCode(taxClass);
        result = 31 * result + java.util.Objects.hashCode(terms);
        result = 31 * result + java.util.Objects.hashCode(tax);
        result = 31 * result + java.util.Objects.hashCode(invoiceTax);
        return result;
    }

    
    
    

}


