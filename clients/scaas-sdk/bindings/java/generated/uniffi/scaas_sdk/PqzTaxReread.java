package uniffi.scaas_sdk;

/**
 * A new build read of a payment: what changed, and the word that confirms it.
 */
public class PqzTaxReread {
    /**
     * empty: nothing changed, and there is nothing to confirm
     */
    private java.util.List<PqzTaxChange> changes;
    /**
     * what [`super::Confidential::pqz_tax_confirm`] takes once the person has seen `changes`
     */
    private java.lang.String confirm;

    public PqzTaxReread(
        java.util.List<PqzTaxChange> changes, 
        java.lang.String confirm
    ) {
        
        this.changes = changes;
        
        this.confirm = confirm;
    }
    
    public java.util.List<PqzTaxChange> changes() {
        return this.changes;
    }
    
    public java.lang.String confirm() {
        return this.confirm;
    }
    public void setChanges(java.util.List<PqzTaxChange> changes) {
        this.changes = changes;
    }
    public void setConfirm(java.lang.String confirm) {
        this.confirm = confirm;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof PqzTaxReread) {
            PqzTaxReread t = (PqzTaxReread) other;
            return (
              java.util.Objects.equals(changes, t.changes) && 
              
              java.util.Objects.equals(confirm, t.confirm)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(changes);
        result = 31 * result + java.util.Objects.hashCode(confirm);
        return result;
    }

    
    
    

}


