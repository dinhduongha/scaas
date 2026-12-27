package uniffi.scaas_sdk;

/**
 * What [`pqz_anon_audit_scan`](crate::confidential::Confidential::pqz_anon_audit_scan) returns.
 */
public class PqzAnonAudit {
    /**
     * the final block the pages were read at
     */
    private long block;
    private java.util.List<PqzAnonAuditDeposit> deposits;
    private java.util.List<PqzAnonAuditSpend> spends;

    public PqzAnonAudit(
        long block, 
        java.util.List<PqzAnonAuditDeposit> deposits, 
        java.util.List<PqzAnonAuditSpend> spends
    ) {
        
        this.block = block;
        
        this.deposits = deposits;
        
        this.spends = spends;
    }
    
    public long block() {
        return this.block;
    }
    
    public java.util.List<PqzAnonAuditDeposit> deposits() {
        return this.deposits;
    }
    
    public java.util.List<PqzAnonAuditSpend> spends() {
        return this.spends;
    }
    public void setBlock(long block) {
        this.block = block;
    }
    public void setDeposits(java.util.List<PqzAnonAuditDeposit> deposits) {
        this.deposits = deposits;
    }
    public void setSpends(java.util.List<PqzAnonAuditSpend> spends) {
        this.spends = spends;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof PqzAnonAudit) {
            PqzAnonAudit t = (PqzAnonAudit) other;
            return (
              block == t.block && 
              
              java.util.Objects.equals(deposits, t.deposits) && 
              
              java.util.Objects.equals(spends, t.spends)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.lang.Long.hashCode(block);
        result = 31 * result + java.util.Objects.hashCode(deposits);
        result = 31 * result + java.util.Objects.hashCode(spends);
        return result;
    }

    
    
    

}


