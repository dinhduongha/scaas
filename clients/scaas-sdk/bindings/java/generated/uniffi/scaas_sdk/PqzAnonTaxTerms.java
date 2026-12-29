package uniffi.scaas_sdk;

/**
 * What a taxed payment pays and says.
 */
public class PqzAnonTaxTerms {
    private PqzTaxPay pay;
    /**
     * a relayer's fee paid inside the payment, its amount hidden, beside a public `fee_b` of 0; its payee is the account the relayer
     * named to the person
     */
    private PqzHiddenFee hiddenFee;
    /**
     * what that relayer asked, in shielded units: a hidden fee above it is warned of
     */
    private java.lang.String quote;
    private PqzTaxReference reference;

    public PqzAnonTaxTerms(
        PqzTaxPay pay, 
        PqzHiddenFee hiddenFee, 
        java.lang.String quote, 
        PqzTaxReference reference
    ) {
        
        this.pay = pay;
        
        this.hiddenFee = hiddenFee;
        
        this.quote = quote;
        
        this.reference = reference;
    }
    
    public PqzTaxPay pay() {
        return this.pay;
    }
    
    public PqzHiddenFee hiddenFee() {
        return this.hiddenFee;
    }
    
    public java.lang.String quote() {
        return this.quote;
    }
    
    public PqzTaxReference reference() {
        return this.reference;
    }
    public void setPay(PqzTaxPay pay) {
        this.pay = pay;
    }
    public void setHiddenFee(PqzHiddenFee hiddenFee) {
        this.hiddenFee = hiddenFee;
    }
    public void setQuote(java.lang.String quote) {
        this.quote = quote;
    }
    public void setReference(PqzTaxReference reference) {
        this.reference = reference;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof PqzAnonTaxTerms) {
            PqzAnonTaxTerms t = (PqzAnonTaxTerms) other;
            return (
              java.util.Objects.equals(pay, t.pay) && 
              
              java.util.Objects.equals(hiddenFee, t.hiddenFee) && 
              
              java.util.Objects.equals(quote, t.quote) && 
              
              java.util.Objects.equals(reference, t.reference)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(pay);
        result = 31 * result + java.util.Objects.hashCode(hiddenFee);
        result = 31 * result + java.util.Objects.hashCode(quote);
        result = 31 * result + java.util.Objects.hashCode(reference);
        return result;
    }

    
    
    

}


