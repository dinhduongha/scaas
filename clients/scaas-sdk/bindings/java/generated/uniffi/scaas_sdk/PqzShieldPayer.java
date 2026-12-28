package uniffi.scaas_sdk;

/**
 * Who shielded, and how much, in shielded units.
 */
public class PqzShieldPayer {
    private java.lang.String payer;
    /**
     * decimal
     */
    private java.lang.String amount;

    public PqzShieldPayer(
        java.lang.String payer, 
        java.lang.String amount
    ) {
        
        this.payer = payer;
        
        this.amount = amount;
    }
    
    public java.lang.String payer() {
        return this.payer;
    }
    
    public java.lang.String amount() {
        return this.amount;
    }
    public void setPayer(java.lang.String payer) {
        this.payer = payer;
    }
    public void setAmount(java.lang.String amount) {
        this.amount = amount;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof PqzShieldPayer) {
            PqzShieldPayer t = (PqzShieldPayer) other;
            return (
              java.util.Objects.equals(payer, t.payer) && 
              
              java.util.Objects.equals(amount, t.amount)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(payer);
        result = 31 * result + java.util.Objects.hashCode(amount);
        return result;
    }

    
    
    

}


