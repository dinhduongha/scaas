package uniffi.scaas_sdk;

/**
 * One credit of the account.
 */
public class ZetherReceived {
    private long pendingSeq;
    /**
     * decimal, in shielded units, of the account's own leg; `None`: not read, never 0
     */
    private java.lang.String amount;
    private ZetherReceivedFrom from;
    /**
     * the second auditor the payment names; `None`: none, or a credit that was not read
     */
    private ZetherSecondAuditorOf secondAuditor;

    public ZetherReceived(
        long pendingSeq, 
        java.lang.String amount, 
        ZetherReceivedFrom from, 
        ZetherSecondAuditorOf secondAuditor
    ) {
        
        this.pendingSeq = pendingSeq;
        
        this.amount = amount;
        
        this.from = from;
        
        this.secondAuditor = secondAuditor;
    }
    
    public long pendingSeq() {
        return this.pendingSeq;
    }
    
    public java.lang.String amount() {
        return this.amount;
    }
    
    public ZetherReceivedFrom from() {
        return this.from;
    }
    
    public ZetherSecondAuditorOf secondAuditor() {
        return this.secondAuditor;
    }
    public void setPendingSeq(long pendingSeq) {
        this.pendingSeq = pendingSeq;
    }
    public void setAmount(java.lang.String amount) {
        this.amount = amount;
    }
    public void setFrom(ZetherReceivedFrom from) {
        this.from = from;
    }
    public void setSecondAuditor(ZetherSecondAuditorOf secondAuditor) {
        this.secondAuditor = secondAuditor;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof ZetherReceived) {
            ZetherReceived t = (ZetherReceived) other;
            return (
              pendingSeq == t.pendingSeq && 
              
              java.util.Objects.equals(amount, t.amount) && 
              
              java.util.Objects.equals(from, t.from) && 
              
              java.util.Objects.equals(secondAuditor, t.secondAuditor)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.lang.Long.hashCode(pendingSeq);
        result = 31 * result + java.util.Objects.hashCode(amount);
        result = 31 * result + java.util.Objects.hashCode(from);
        result = 31 * result + java.util.Objects.hashCode(secondAuditor);
        return result;
    }

    
    
    

}


