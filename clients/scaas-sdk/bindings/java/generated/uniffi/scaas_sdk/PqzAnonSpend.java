package uniffi.scaas_sdk;

/**
 * A spend on a note's line.
 */
public class PqzAnonSpend {
    /**
     * the chain's, `0x` + 128 hex
     */
    private java.lang.String nullifier;
    private PqzAnonAmount amount;
    /**
     * the payout is hidden
     */
    private boolean hidden;
    private PqzAnonOwes owes;
    /**
     * a payment with tax: whom it paid and what
     */
    private PqzAnonTaxPaid tax;

    public PqzAnonSpend(
        java.lang.String nullifier, 
        PqzAnonAmount amount, 
        boolean hidden, 
        PqzAnonOwes owes, 
        PqzAnonTaxPaid tax
    ) {
        
        this.nullifier = nullifier;
        
        this.amount = amount;
        
        this.hidden = hidden;
        
        this.owes = owes;
        
        this.tax = tax;
    }
    
    public java.lang.String nullifier() {
        return this.nullifier;
    }
    
    public PqzAnonAmount amount() {
        return this.amount;
    }
    
    public boolean hidden() {
        return this.hidden;
    }
    
    public PqzAnonOwes owes() {
        return this.owes;
    }
    
    public PqzAnonTaxPaid tax() {
        return this.tax;
    }
    public void setNullifier(java.lang.String nullifier) {
        this.nullifier = nullifier;
    }
    public void setAmount(PqzAnonAmount amount) {
        this.amount = amount;
    }
    public void setHidden(boolean hidden) {
        this.hidden = hidden;
    }
    public void setOwes(PqzAnonOwes owes) {
        this.owes = owes;
    }
    public void setTax(PqzAnonTaxPaid tax) {
        this.tax = tax;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof PqzAnonSpend) {
            PqzAnonSpend t = (PqzAnonSpend) other;
            return (
              java.util.Objects.equals(nullifier, t.nullifier) && 
              
              java.util.Objects.equals(amount, t.amount) && 
              
              hidden == t.hidden && 
              
              java.util.Objects.equals(owes, t.owes) && 
              
              java.util.Objects.equals(tax, t.tax)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(nullifier);
        result = 31 * result + java.util.Objects.hashCode(amount);
        result = 31 * result + java.lang.Boolean.hashCode(hidden);
        result = 31 * result + java.util.Objects.hashCode(owes);
        result = 31 * result + java.util.Objects.hashCode(tax);
        return result;
    }

    
    
    

}


