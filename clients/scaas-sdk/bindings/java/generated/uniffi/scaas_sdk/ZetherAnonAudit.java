package uniffi.scaas_sdk;

/**
 * What [`Confidential::zether_anon_audit_scan`] returns, in the pool's order.
 */
public class ZetherAnonAudit {
    /**
     * the final block the scan's last pages were read at
     */
    private long block;
    private java.util.List<ZetherAnonAuditDeposit> deposits;
    private java.util.List<ZetherAnonAuditSpend> spends;

    public ZetherAnonAudit(
        long block, 
        java.util.List<ZetherAnonAuditDeposit> deposits, 
        java.util.List<ZetherAnonAuditSpend> spends
    ) {
        
        this.block = block;
        
        this.deposits = deposits;
        
        this.spends = spends;
    }
    
    public long block() {
        return this.block;
    }
    
    public java.util.List<ZetherAnonAuditDeposit> deposits() {
        return this.deposits;
    }
    
    public java.util.List<ZetherAnonAuditSpend> spends() {
        return this.spends;
    }
    public void setBlock(long block) {
        this.block = block;
    }
    public void setDeposits(java.util.List<ZetherAnonAuditDeposit> deposits) {
        this.deposits = deposits;
    }
    public void setSpends(java.util.List<ZetherAnonAuditSpend> spends) {
        this.spends = spends;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof ZetherAnonAudit) {
            ZetherAnonAudit t = (ZetherAnonAudit) other;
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


