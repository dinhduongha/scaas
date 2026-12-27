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
     * 1 a withdraw, 2 a ragequit, 3 a withdraw in two steps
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

    public PqzAnonAuditSpend(
        java.lang.String nullifierKey, 
        byte kind, 
        java.lang.String recipient, 
        java.lang.String fee, 
        PqzAnonAuditAmount amount, 
        PqzAnonAuditLink link
    ) {
        
        this.nullifierKey = nullifierKey;
        
        this.kind = kind;
        
        this.recipient = recipient;
        
        this.fee = fee;
        
        this.amount = amount;
        
        this.link = link;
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
              
              java.util.Objects.equals(link, t.link)
              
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
        return result;
    }

    
    
    

}


