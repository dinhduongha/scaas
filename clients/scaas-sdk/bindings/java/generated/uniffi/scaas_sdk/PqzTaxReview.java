package uniffi.scaas_sdk;

/**
 * What a taxed payment comes to before anything of it is proven.
 */
public class PqzTaxReview {
    /**
     * its figures against the chain's limits: `None` where it fits, or where the chain has no measured gas of its form
     */
    private TaxFit fit;
    /**
     * what to be wary of: `warning.live`, the operations of this payment that may still land, each with its deadline (unix
     * seconds) and nothing built of it before; `warning.record`, what an operation of it was built from was lost;
     * `warning.paid`, what was handed back of `paid`
     */
    private java.util.List<ReviewField> warnings;
    /**
     * the operations by which this payment, or another under its reference, was paid or may be, where one of them was not handed
     * back in `paid_confirmed`: the prepare is `PayIdPaid` until all are, and `fit` says nothing yet. Beside a landed one, each
     * operation of this payment whose own nonce another call spent is here too. What was pruned of a payment is here by the
     * payment's own name
     */
    private java.util.List<java.lang.String> paid;
    /**
     * of a payment with a second auditor: everything it will do, for the person to confirm; `None` beside `fit` or `paid`
     */
    private PqzSecondReview second;

    public PqzTaxReview(
        TaxFit fit, 
        java.util.List<ReviewField> warnings, 
        java.util.List<java.lang.String> paid, 
        PqzSecondReview second
    ) {
        
        this.fit = fit;
        
        this.warnings = warnings;
        
        this.paid = paid;
        
        this.second = second;
    }
    
    public TaxFit fit() {
        return this.fit;
    }
    
    public java.util.List<ReviewField> warnings() {
        return this.warnings;
    }
    
    public java.util.List<java.lang.String> paid() {
        return this.paid;
    }
    
    public PqzSecondReview second() {
        return this.second;
    }
    public void setFit(TaxFit fit) {
        this.fit = fit;
    }
    public void setWarnings(java.util.List<ReviewField> warnings) {
        this.warnings = warnings;
    }
    public void setPaid(java.util.List<java.lang.String> paid) {
        this.paid = paid;
    }
    public void setSecond(PqzSecondReview second) {
        this.second = second;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof PqzTaxReview) {
            PqzTaxReview t = (PqzTaxReview) other;
            return (
              java.util.Objects.equals(fit, t.fit) && 
              
              java.util.Objects.equals(warnings, t.warnings) && 
              
              java.util.Objects.equals(paid, t.paid) && 
              
              java.util.Objects.equals(second, t.second)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(fit);
        result = 31 * result + java.util.Objects.hashCode(warnings);
        result = 31 * result + java.util.Objects.hashCode(paid);
        result = 31 * result + java.util.Objects.hashCode(second);
        return result;
    }

    
    
    

}


