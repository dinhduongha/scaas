package uniffi.scaas_sdk;

/**
 * A recorded order as the token keeps it (`order(recordId)`): what it named and what was done under it.
 */
public class OrderRecord {
    private java.lang.String subject;
    private java.lang.String beneficiary;
    private long freezeUntil;
    private boolean revoked;
    private java.lang.String maxAmount;
    private java.lang.String executed;
    private java.lang.String orderId;
    /**
     * the hash of the order's document; `None`: none was given
     */
    private java.lang.String documentHash;
    /**
     * the reference of its revocation; `None`: not revoked
     */
    private java.lang.String reasonRef;

    public OrderRecord(
        java.lang.String subject, 
        java.lang.String beneficiary, 
        long freezeUntil, 
        boolean revoked, 
        java.lang.String maxAmount, 
        java.lang.String executed, 
        java.lang.String orderId, 
        java.lang.String documentHash, 
        java.lang.String reasonRef
    ) {
        
        this.subject = subject;
        
        this.beneficiary = beneficiary;
        
        this.freezeUntil = freezeUntil;
        
        this.revoked = revoked;
        
        this.maxAmount = maxAmount;
        
        this.executed = executed;
        
        this.orderId = orderId;
        
        this.documentHash = documentHash;
        
        this.reasonRef = reasonRef;
    }
    
    public java.lang.String subject() {
        return this.subject;
    }
    
    public java.lang.String beneficiary() {
        return this.beneficiary;
    }
    
    public long freezeUntil() {
        return this.freezeUntil;
    }
    
    public boolean revoked() {
        return this.revoked;
    }
    
    public java.lang.String maxAmount() {
        return this.maxAmount;
    }
    
    public java.lang.String executed() {
        return this.executed;
    }
    
    public java.lang.String orderId() {
        return this.orderId;
    }
    
    public java.lang.String documentHash() {
        return this.documentHash;
    }
    
    public java.lang.String reasonRef() {
        return this.reasonRef;
    }
    public void setSubject(java.lang.String subject) {
        this.subject = subject;
    }
    public void setBeneficiary(java.lang.String beneficiary) {
        this.beneficiary = beneficiary;
    }
    public void setFreezeUntil(long freezeUntil) {
        this.freezeUntil = freezeUntil;
    }
    public void setRevoked(boolean revoked) {
        this.revoked = revoked;
    }
    public void setMaxAmount(java.lang.String maxAmount) {
        this.maxAmount = maxAmount;
    }
    public void setExecuted(java.lang.String executed) {
        this.executed = executed;
    }
    public void setOrderId(java.lang.String orderId) {
        this.orderId = orderId;
    }
    public void setDocumentHash(java.lang.String documentHash) {
        this.documentHash = documentHash;
    }
    public void setReasonRef(java.lang.String reasonRef) {
        this.reasonRef = reasonRef;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof OrderRecord) {
            OrderRecord t = (OrderRecord) other;
            return (
              java.util.Objects.equals(subject, t.subject) && 
              
              java.util.Objects.equals(beneficiary, t.beneficiary) && 
              
              freezeUntil == t.freezeUntil && 
              
              revoked == t.revoked && 
              
              java.util.Objects.equals(maxAmount, t.maxAmount) && 
              
              java.util.Objects.equals(executed, t.executed) && 
              
              java.util.Objects.equals(orderId, t.orderId) && 
              
              java.util.Objects.equals(documentHash, t.documentHash) && 
              
              java.util.Objects.equals(reasonRef, t.reasonRef)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(subject);
        result = 31 * result + java.util.Objects.hashCode(beneficiary);
        result = 31 * result + java.lang.Long.hashCode(freezeUntil);
        result = 31 * result + java.lang.Boolean.hashCode(revoked);
        result = 31 * result + java.util.Objects.hashCode(maxAmount);
        result = 31 * result + java.util.Objects.hashCode(executed);
        result = 31 * result + java.util.Objects.hashCode(orderId);
        result = 31 * result + java.util.Objects.hashCode(documentHash);
        result = 31 * result + java.util.Objects.hashCode(reasonRef);
        return result;
    }

    
    
    

}


