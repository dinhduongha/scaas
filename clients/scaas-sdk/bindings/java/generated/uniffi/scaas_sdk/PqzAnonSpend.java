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

    public PqzAnonSpend(
        java.lang.String nullifier, 
        PqzAnonAmount amount, 
        boolean hidden, 
        PqzAnonOwes owes
    ) {
        
        this.nullifier = nullifier;
        
        this.amount = amount;
        
        this.hidden = hidden;
        
        this.owes = owes;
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

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof PqzAnonSpend) {
            PqzAnonSpend t = (PqzAnonSpend) other;
            return (
              java.util.Objects.equals(nullifier, t.nullifier) && 
              
              java.util.Objects.equals(amount, t.amount) && 
              
              hidden == t.hidden && 
              
              java.util.Objects.equals(owes, t.owes)
              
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
        return result;
    }

    
    
    

}


