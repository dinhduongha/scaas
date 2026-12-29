package uniffi.scaas_sdk;

/**
 * One leg of an entry.
 */
public class PqzAuditLeg {
    private PqzAuditPaid to;
    /**
     * decimal, in shielded units, a decoy's 0 too; `None`: unreadable, its copy opens to no amount
     */
    private java.lang.String amount;

    public PqzAuditLeg(
        PqzAuditPaid to, 
        java.lang.String amount
    ) {
        
        this.to = to;
        
        this.amount = amount;
    }
    
    public PqzAuditPaid to() {
        return this.to;
    }
    
    public java.lang.String amount() {
        return this.amount;
    }
    public void setTo(PqzAuditPaid to) {
        this.to = to;
    }
    public void setAmount(java.lang.String amount) {
        this.amount = amount;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof PqzAuditLeg) {
            PqzAuditLeg t = (PqzAuditLeg) other;
            return (
              java.util.Objects.equals(to, t.to) && 
              
              java.util.Objects.equals(amount, t.amount)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(to);
        result = 31 * result + java.util.Objects.hashCode(amount);
        return result;
    }

    
    
    

}


