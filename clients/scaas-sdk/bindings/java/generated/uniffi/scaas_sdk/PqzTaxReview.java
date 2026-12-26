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
     * seconds) and nothing built of it before; `warning.record`, what an operation of it was built from was lost
     */
    private java.util.List<ReviewField> warnings;

    public PqzTaxReview(
        TaxFit fit, 
        java.util.List<ReviewField> warnings
    ) {
        
        this.fit = fit;
        
        this.warnings = warnings;
    }
    
    public TaxFit fit() {
        return this.fit;
    }
    
    public java.util.List<ReviewField> warnings() {
        return this.warnings;
    }
    public void setFit(TaxFit fit) {
        this.fit = fit;
    }
    public void setWarnings(java.util.List<ReviewField> warnings) {
        this.warnings = warnings;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof PqzTaxReview) {
            PqzTaxReview t = (PqzTaxReview) other;
            return (
              java.util.Objects.equals(fit, t.fit) && 
              
              java.util.Objects.equals(warnings, t.warnings)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(fit);
        result = 31 * result + java.util.Objects.hashCode(warnings);
        return result;
    }

    
    
    

}


