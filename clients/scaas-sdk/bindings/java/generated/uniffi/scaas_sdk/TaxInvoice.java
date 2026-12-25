package uniffi.scaas_sdk;

/**
 * A decoded amount-hidden payment request, by its fields. An absent field is `None`, never a zero.
 */
public class TaxInvoice {
    private java.lang.String chainUid;
    private java.lang.String token;
    /**
     * the seller's UA
     */
    private java.lang.String to;
    /**
     * the only UA that may pay it
     */
    private java.lang.String payer;
    /**
     * the price before tax, decimal public base units
     */
    private java.lang.String amount;
    private java.lang.Integer taxRatePpm;
    private java.lang.String taxAmount;
    private InvoiceReference reference;
    /**
     * unix seconds
     */
    private java.lang.Long validUntil;
    private InvoiceSignature signature;

    public TaxInvoice(
        java.lang.String chainUid, 
        java.lang.String token, 
        java.lang.String to, 
        java.lang.String payer, 
        java.lang.String amount, 
        java.lang.Integer taxRatePpm, 
        java.lang.String taxAmount, 
        InvoiceReference reference, 
        java.lang.Long validUntil, 
        InvoiceSignature signature
    ) {
        
        this.chainUid = chainUid;
        
        this.token = token;
        
        this.to = to;
        
        this.payer = payer;
        
        this.amount = amount;
        
        this.taxRatePpm = taxRatePpm;
        
        this.taxAmount = taxAmount;
        
        this.reference = reference;
        
        this.validUntil = validUntil;
        
        this.signature = signature;
    }
    
    public java.lang.String chainUid() {
        return this.chainUid;
    }
    
    public java.lang.String token() {
        return this.token;
    }
    
    public java.lang.String to() {
        return this.to;
    }
    
    public java.lang.String payer() {
        return this.payer;
    }
    
    public java.lang.String amount() {
        return this.amount;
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
    
    public java.lang.Long validUntil() {
        return this.validUntil;
    }
    
    public InvoiceSignature signature() {
        return this.signature;
    }
    public void setChainUid(java.lang.String chainUid) {
        this.chainUid = chainUid;
    }
    public void setToken(java.lang.String token) {
        this.token = token;
    }
    public void setTo(java.lang.String to) {
        this.to = to;
    }
    public void setPayer(java.lang.String payer) {
        this.payer = payer;
    }
    public void setAmount(java.lang.String amount) {
        this.amount = amount;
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
    public void setValidUntil(java.lang.Long validUntil) {
        this.validUntil = validUntil;
    }
    public void setSignature(InvoiceSignature signature) {
        this.signature = signature;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof TaxInvoice) {
            TaxInvoice t = (TaxInvoice) other;
            return (
              java.util.Objects.equals(chainUid, t.chainUid) && 
              
              java.util.Objects.equals(token, t.token) && 
              
              java.util.Objects.equals(to, t.to) && 
              
              java.util.Objects.equals(payer, t.payer) && 
              
              java.util.Objects.equals(amount, t.amount) && 
              
              java.util.Objects.equals(taxRatePpm, t.taxRatePpm) && 
              
              java.util.Objects.equals(taxAmount, t.taxAmount) && 
              
              java.util.Objects.equals(reference, t.reference) && 
              
              java.util.Objects.equals(validUntil, t.validUntil) && 
              
              java.util.Objects.equals(signature, t.signature)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(chainUid);
        result = 31 * result + java.util.Objects.hashCode(token);
        result = 31 * result + java.util.Objects.hashCode(to);
        result = 31 * result + java.util.Objects.hashCode(payer);
        result = 31 * result + java.util.Objects.hashCode(amount);
        result = 31 * result + java.util.Objects.hashCode(taxRatePpm);
        result = 31 * result + java.util.Objects.hashCode(taxAmount);
        result = 31 * result + java.util.Objects.hashCode(reference);
        result = 31 * result + java.util.Objects.hashCode(validUntil);
        result = 31 * result + java.util.Objects.hashCode(signature);
        return result;
    }

    
    
    

}


