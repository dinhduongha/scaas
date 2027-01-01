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
    /**
     * of a payment with tax on a token with the opening: whether the leg's recipient can read it. `Some(false)`: the payer gave the
     * auditor a good copy and the recipient none. `None`: another entry or token, or the auditor's own opening does not open
     */
    private java.lang.Boolean recipientReads;

    public PqzAuditLeg(
        PqzAuditPaid to, 
        java.lang.String amount, 
        java.lang.Boolean recipientReads
    ) {
        
        this.to = to;
        
        this.amount = amount;
        
        this.recipientReads = recipientReads;
    }
    
    public PqzAuditPaid to() {
        return this.to;
    }
    
    public java.lang.String amount() {
        return this.amount;
    }
    
    public java.lang.Boolean recipientReads() {
        return this.recipientReads;
    }
    public void setTo(PqzAuditPaid to) {
        this.to = to;
    }
    public void setAmount(java.lang.String amount) {
        this.amount = amount;
    }
    public void setRecipientReads(java.lang.Boolean recipientReads) {
        this.recipientReads = recipientReads;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof PqzAuditLeg) {
            PqzAuditLeg t = (PqzAuditLeg) other;
            return (
              java.util.Objects.equals(to, t.to) && 
              
              java.util.Objects.equals(amount, t.amount) && 
              
              java.util.Objects.equals(recipientReads, t.recipientReads)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(to);
        result = 31 * result + java.util.Objects.hashCode(amount);
        result = 31 * result + java.util.Objects.hashCode(recipientReads);
        return result;
    }

    
    
    

}


