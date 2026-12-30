package uniffi.scaas_sdk;

/**
 * A seller's invoice to make on a PQZ token with tax classes.
 */
public class PqzTaxInvoiceRequest {
    /**
     * the seller's own UA key, whose UA is the payee
     */
    private KeyRef signer;
    private java.lang.String chain;
    private java.lang.String token;
    /**
     * the price before tax, decimal public base units; `None`: the buyer's word
     */
    private java.lang.String amount;
    /**
     * the tax as a rate or as an amount beside a price, or neither
     */
    private java.lang.Integer taxRatePpm;
    private java.lang.String taxAmount;
    /**
     * the seller's `payNo`, `0x` + 64 hex, committed to with a fresh salt; `None`: no reference
     */
    private java.lang.String payNo;
    private java.lang.String payer;
    /**
     * unix seconds
     */
    private java.lang.Long validUntil;
    /**
     * sign it with `signer`, the key that also spends
     */
    private boolean sign;

    public PqzTaxInvoiceRequest(
        KeyRef signer, 
        java.lang.String chain, 
        java.lang.String token, 
        java.lang.String amount, 
        java.lang.Integer taxRatePpm, 
        java.lang.String taxAmount, 
        java.lang.String payNo, 
        java.lang.String payer, 
        java.lang.Long validUntil, 
        boolean sign
    ) {
        
        this.signer = signer;
        
        this.chain = chain;
        
        this.token = token;
        
        this.amount = amount;
        
        this.taxRatePpm = taxRatePpm;
        
        this.taxAmount = taxAmount;
        
        this.payNo = payNo;
        
        this.payer = payer;
        
        this.validUntil = validUntil;
        
        this.sign = sign;
    }
    
    public KeyRef signer() {
        return this.signer;
    }
    
    public java.lang.String chain() {
        return this.chain;
    }
    
    public java.lang.String token() {
        return this.token;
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
    
    public java.lang.String payNo() {
        return this.payNo;
    }
    
    public java.lang.String payer() {
        return this.payer;
    }
    
    public java.lang.Long validUntil() {
        return this.validUntil;
    }
    
    public boolean sign() {
        return this.sign;
    }
    public void setSigner(KeyRef signer) {
        this.signer = signer;
    }
    public void setChain(java.lang.String chain) {
        this.chain = chain;
    }
    public void setToken(java.lang.String token) {
        this.token = token;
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
    public void setPayNo(java.lang.String payNo) {
        this.payNo = payNo;
    }
    public void setPayer(java.lang.String payer) {
        this.payer = payer;
    }
    public void setValidUntil(java.lang.Long validUntil) {
        this.validUntil = validUntil;
    }
    public void setSign(boolean sign) {
        this.sign = sign;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof PqzTaxInvoiceRequest) {
            PqzTaxInvoiceRequest t = (PqzTaxInvoiceRequest) other;
            return (
              java.util.Objects.equals(signer, t.signer) && 
              
              java.util.Objects.equals(chain, t.chain) && 
              
              java.util.Objects.equals(token, t.token) && 
              
              java.util.Objects.equals(amount, t.amount) && 
              
              java.util.Objects.equals(taxRatePpm, t.taxRatePpm) && 
              
              java.util.Objects.equals(taxAmount, t.taxAmount) && 
              
              java.util.Objects.equals(payNo, t.payNo) && 
              
              java.util.Objects.equals(payer, t.payer) && 
              
              java.util.Objects.equals(validUntil, t.validUntil) && 
              
              sign == t.sign
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(signer);
        result = 31 * result + java.util.Objects.hashCode(chain);
        result = 31 * result + java.util.Objects.hashCode(token);
        result = 31 * result + java.util.Objects.hashCode(amount);
        result = 31 * result + java.util.Objects.hashCode(taxRatePpm);
        result = 31 * result + java.util.Objects.hashCode(taxAmount);
        result = 31 * result + java.util.Objects.hashCode(payNo);
        result = 31 * result + java.util.Objects.hashCode(payer);
        result = 31 * result + java.util.Objects.hashCode(validUntil);
        result = 31 * result + java.lang.Boolean.hashCode(sign);
        return result;
    }

    
    
    

}


