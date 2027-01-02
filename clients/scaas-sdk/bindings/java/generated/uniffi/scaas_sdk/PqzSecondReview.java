package uniffi.scaas_sdk;

/**
 * What a payment with a second auditor will do, for the person to see before anything is proven.
 */
public class PqzSecondReview {
    /**
     * the payment, the token's auditor, and every statement on the second one (`secondAuditor.…`)
     */
    private java.util.List<ReviewField> fields;
    /**
     * what [`PqzSecondAuditor::confirm`] takes once the person has seen all of it
     */
    private java.lang.String confirm;

    public PqzSecondReview(
        java.util.List<ReviewField> fields, 
        java.lang.String confirm
    ) {
        
        this.fields = fields;
        
        this.confirm = confirm;
    }
    
    public java.util.List<ReviewField> fields() {
        return this.fields;
    }
    
    public java.lang.String confirm() {
        return this.confirm;
    }
    public void setFields(java.util.List<ReviewField> fields) {
        this.fields = fields;
    }
    public void setConfirm(java.lang.String confirm) {
        this.confirm = confirm;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof PqzSecondReview) {
            PqzSecondReview t = (PqzSecondReview) other;
            return (
              java.util.Objects.equals(fields, t.fields) && 
              
              java.util.Objects.equals(confirm, t.confirm)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(fields);
        result = 31 * result + java.util.Objects.hashCode(confirm);
        return result;
    }

    
    
    

}


