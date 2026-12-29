package uniffi.scaas_sdk;

/**
 * A relayer's fee paid inside the payment, its amount hidden from everyone but the relayer (and the auditor): decimal shielded
 * units. An amount of 0 is no fee, and the payment carries none.
 */
public class ZetherHiddenFee {
    private java.lang.String payee;
    private java.lang.String amount;

    public ZetherHiddenFee(
        java.lang.String payee, 
        java.lang.String amount
    ) {
        
        this.payee = payee;
        
        this.amount = amount;
    }
    
    public java.lang.String payee() {
        return this.payee;
    }
    
    public java.lang.String amount() {
        return this.amount;
    }
    public void setPayee(java.lang.String payee) {
        this.payee = payee;
    }
    public void setAmount(java.lang.String amount) {
        this.amount = amount;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof ZetherHiddenFee) {
            ZetherHiddenFee t = (ZetherHiddenFee) other;
            return (
              java.util.Objects.equals(payee, t.payee) && 
              
              java.util.Objects.equals(amount, t.amount)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(payee);
        result = 31 * result + java.util.Objects.hashCode(amount);
        return result;
    }

    
    
    

}


