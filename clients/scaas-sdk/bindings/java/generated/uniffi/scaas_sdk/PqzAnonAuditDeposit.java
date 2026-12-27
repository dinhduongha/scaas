package uniffi.scaas_sdk;

/**
 * A deposit at its number.
 */
public class PqzAnonAuditDeposit {
    private long depositNo;
    /**
     * `0x` + 64 hex
     */
    private java.lang.String depositor;
    /**
     * none: in the sink still
     */
    private java.lang.Integer leafIndex;
    private boolean excluded;
    private PqzAnonAuditAmount amount;

    public PqzAnonAuditDeposit(
        long depositNo, 
        java.lang.String depositor, 
        java.lang.Integer leafIndex, 
        boolean excluded, 
        PqzAnonAuditAmount amount
    ) {
        
        this.depositNo = depositNo;
        
        this.depositor = depositor;
        
        this.leafIndex = leafIndex;
        
        this.excluded = excluded;
        
        this.amount = amount;
    }
    
    public long depositNo() {
        return this.depositNo;
    }
    
    public java.lang.String depositor() {
        return this.depositor;
    }
    
    public java.lang.Integer leafIndex() {
        return this.leafIndex;
    }
    
    public boolean excluded() {
        return this.excluded;
    }
    
    public PqzAnonAuditAmount amount() {
        return this.amount;
    }
    public void setDepositNo(long depositNo) {
        this.depositNo = depositNo;
    }
    public void setDepositor(java.lang.String depositor) {
        this.depositor = depositor;
    }
    public void setLeafIndex(java.lang.Integer leafIndex) {
        this.leafIndex = leafIndex;
    }
    public void setExcluded(boolean excluded) {
        this.excluded = excluded;
    }
    public void setAmount(PqzAnonAuditAmount amount) {
        this.amount = amount;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof PqzAnonAuditDeposit) {
            PqzAnonAuditDeposit t = (PqzAnonAuditDeposit) other;
            return (
              depositNo == t.depositNo && 
              
              java.util.Objects.equals(depositor, t.depositor) && 
              
              java.util.Objects.equals(leafIndex, t.leafIndex) && 
              
              excluded == t.excluded && 
              
              java.util.Objects.equals(amount, t.amount)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.lang.Long.hashCode(depositNo);
        result = 31 * result + java.util.Objects.hashCode(depositor);
        result = 31 * result + java.util.Objects.hashCode(leafIndex);
        result = 31 * result + java.lang.Boolean.hashCode(excluded);
        result = 31 * result + java.util.Objects.hashCode(amount);
        return result;
    }

    
    
    

}


