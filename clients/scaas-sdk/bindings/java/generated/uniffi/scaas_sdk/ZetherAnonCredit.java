package uniffi.scaas_sdk;

/**
 * A received hidden credit (ZAP-0053 (3)): the kind-3 spend's nullifier and the amount recovered from the slots of
 * `poolCredits[nf]` with the Zether account's key.
 */
public class ZetherAnonCredit {
    /**
     * `0x` + 64 hex
     */
    private java.lang.String nf;
    private ZetherAnonAmount amount;
    /**
     * the second auditor the payment names; `None`: none
     */
    private ZetherSecondAuditorOf secondAuditor;

    public ZetherAnonCredit(
        java.lang.String nf, 
        ZetherAnonAmount amount, 
        ZetherSecondAuditorOf secondAuditor
    ) {
        
        this.nf = nf;
        
        this.amount = amount;
        
        this.secondAuditor = secondAuditor;
    }
    
    public java.lang.String nf() {
        return this.nf;
    }
    
    public ZetherAnonAmount amount() {
        return this.amount;
    }
    
    public ZetherSecondAuditorOf secondAuditor() {
        return this.secondAuditor;
    }
    public void setNf(java.lang.String nf) {
        this.nf = nf;
    }
    public void setAmount(ZetherAnonAmount amount) {
        this.amount = amount;
    }
    public void setSecondAuditor(ZetherSecondAuditorOf secondAuditor) {
        this.secondAuditor = secondAuditor;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof ZetherAnonCredit) {
            ZetherAnonCredit t = (ZetherAnonCredit) other;
            return (
              java.util.Objects.equals(nf, t.nf) && 
              
              java.util.Objects.equals(amount, t.amount) && 
              
              java.util.Objects.equals(secondAuditor, t.secondAuditor)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(nf);
        result = 31 * result + java.util.Objects.hashCode(amount);
        result = 31 * result + java.util.Objects.hashCode(secondAuditor);
        return result;
    }

    
    
    

}


