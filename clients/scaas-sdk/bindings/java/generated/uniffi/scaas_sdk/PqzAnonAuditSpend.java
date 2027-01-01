package uniffi.scaas_sdk;

/**
 * A spend, in the order of the pool's log.
 */
public class PqzAnonAuditSpend {
    /**
     * its nullifier's hash, `0x` + 64 hex
     */
    private java.lang.String nullifierKey;
    /**
     * 1 a withdraw, 2 a ragequit, 3 a withdraw in two steps; with a second auditor 4 a withdraw in two steps, 5 a hidden withdraw in one
     */
    private byte kind;
    /**
     * who is paid, `0x` + 64 hex; none: a ragequit, which pays its depositor
     */
    private java.lang.String recipient;
    /**
     * the token fee, decimal
     */
    private java.lang.String fee;
    private PqzAnonAuditAmount amount;
    private PqzAnonAuditLink link;
    /**
     * the second auditor the payer named, `0x` + 64 hex: of kinds 4 and 5, from the first step on
     */
    private java.lang.String secondAuditor;
    /**
     * whether that second auditor can read the payment: of a hidden payout on a token with the opening, by this auditor's own read. `Some(false)`:
     * to it the payment did not happen. `None`: not known here, as of a first step or where this auditor reads nothing
     */
    private java.lang.Boolean secondReads;
    /**
     * the reference named beside it, `0x` + 64 hex; none: no second auditor, or the payer gave no reference
     */
    private java.lang.String payId;

    public PqzAnonAuditSpend(
        java.lang.String nullifierKey, 
        byte kind, 
        java.lang.String recipient, 
        java.lang.String fee, 
        PqzAnonAuditAmount amount, 
        PqzAnonAuditLink link, 
        java.lang.String secondAuditor, 
        java.lang.Boolean secondReads, 
        java.lang.String payId
    ) {
        
        this.nullifierKey = nullifierKey;
        
        this.kind = kind;
        
        this.recipient = recipient;
        
        this.fee = fee;
        
        this.amount = amount;
        
        this.link = link;
        
        this.secondAuditor = secondAuditor;
        
        this.secondReads = secondReads;
        
        this.payId = payId;
    }
    
    public java.lang.String nullifierKey() {
        return this.nullifierKey;
    }
    
    public byte kind() {
        return this.kind;
    }
    
    public java.lang.String recipient() {
        return this.recipient;
    }
    
    public java.lang.String fee() {
        return this.fee;
    }
    
    public PqzAnonAuditAmount amount() {
        return this.amount;
    }
    
    public PqzAnonAuditLink link() {
        return this.link;
    }
    
    public java.lang.String secondAuditor() {
        return this.secondAuditor;
    }
    
    public java.lang.Boolean secondReads() {
        return this.secondReads;
    }
    
    public java.lang.String payId() {
        return this.payId;
    }
    public void setNullifierKey(java.lang.String nullifierKey) {
        this.nullifierKey = nullifierKey;
    }
    public void setKind(byte kind) {
        this.kind = kind;
    }
    public void setRecipient(java.lang.String recipient) {
        this.recipient = recipient;
    }
    public void setFee(java.lang.String fee) {
        this.fee = fee;
    }
    public void setAmount(PqzAnonAuditAmount amount) {
        this.amount = amount;
    }
    public void setLink(PqzAnonAuditLink link) {
        this.link = link;
    }
    public void setSecondAuditor(java.lang.String secondAuditor) {
        this.secondAuditor = secondAuditor;
    }
    public void setSecondReads(java.lang.Boolean secondReads) {
        this.secondReads = secondReads;
    }
    public void setPayId(java.lang.String payId) {
        this.payId = payId;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof PqzAnonAuditSpend) {
            PqzAnonAuditSpend t = (PqzAnonAuditSpend) other;
            return (
              java.util.Objects.equals(nullifierKey, t.nullifierKey) && 
              
              kind == t.kind && 
              
              java.util.Objects.equals(recipient, t.recipient) && 
              
              java.util.Objects.equals(fee, t.fee) && 
              
              java.util.Objects.equals(amount, t.amount) && 
              
              java.util.Objects.equals(link, t.link) && 
              
              java.util.Objects.equals(secondAuditor, t.secondAuditor) && 
              
              java.util.Objects.equals(secondReads, t.secondReads) && 
              
              java.util.Objects.equals(payId, t.payId)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(nullifierKey);
        result = 31 * result + java.lang.Byte.hashCode(kind);
        result = 31 * result + java.util.Objects.hashCode(recipient);
        result = 31 * result + java.util.Objects.hashCode(fee);
        result = 31 * result + java.util.Objects.hashCode(amount);
        result = 31 * result + java.util.Objects.hashCode(link);
        result = 31 * result + java.util.Objects.hashCode(secondAuditor);
        result = 31 * result + java.util.Objects.hashCode(secondReads);
        result = 31 * result + java.util.Objects.hashCode(payId);
        return result;
    }

    
    
    

}


