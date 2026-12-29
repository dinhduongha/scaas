package uniffi.scaas_sdk;

/**
 * What a taxed payment will do, for the person to see before anything is proven.
 */
public class ZetherTaxReview {
    /**
     * the amounts, the class with its bounds, the accounts, the auditor, who reads the reference, what to be wary of
     * (`warning.…`)
     */
    private java.util.List<ReviewField> fields;
    /**
     * what a new read replaced since the person last confirmed this payment
     */
    private java.util.List<ZetherTaxChange> changes;
    /**
     * what [`super::Confidential::prepare_zether_tax_payment`] takes once the person has seen all of it
     */
    private java.lang.String confirm;

    public ZetherTaxReview(
        java.util.List<ReviewField> fields, 
        java.util.List<ZetherTaxChange> changes, 
        java.lang.String confirm
    ) {
        
        this.fields = fields;
        
        this.changes = changes;
        
        this.confirm = confirm;
    }
    
    public java.util.List<ReviewField> fields() {
        return this.fields;
    }
    
    public java.util.List<ZetherTaxChange> changes() {
        return this.changes;
    }
    
    public java.lang.String confirm() {
        return this.confirm;
    }
    public void setFields(java.util.List<ReviewField> fields) {
        this.fields = fields;
    }
    public void setChanges(java.util.List<ZetherTaxChange> changes) {
        this.changes = changes;
    }
    public void setConfirm(java.lang.String confirm) {
        this.confirm = confirm;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof ZetherTaxReview) {
            ZetherTaxReview t = (ZetherTaxReview) other;
            return (
              java.util.Objects.equals(fields, t.fields) && 
              
              java.util.Objects.equals(changes, t.changes) && 
              
              java.util.Objects.equals(confirm, t.confirm)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(fields);
        result = 31 * result + java.util.Objects.hashCode(changes);
        result = 31 * result + java.util.Objects.hashCode(confirm);
        return result;
    }

    
    
    

}


