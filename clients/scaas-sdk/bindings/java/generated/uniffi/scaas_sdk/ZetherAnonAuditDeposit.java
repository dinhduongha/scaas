package uniffi.scaas_sdk;

/**
 * A deposit at its position in `poolDeposits`.
 */
public class ZetherAnonAuditDeposit {
    private long position;
    private java.lang.String label;
    private java.lang.String depositor;
    private long leafIndex;
    private boolean excluded;
    /**
     * the reference its exclusion was made with; `None`: not excluded
     */
    private java.lang.String excludeRef;
    private ZetherAnonAuditAmount amount;

    public ZetherAnonAuditDeposit(
        long position, 
        java.lang.String label, 
        java.lang.String depositor, 
        long leafIndex, 
        boolean excluded, 
        java.lang.String excludeRef, 
        ZetherAnonAuditAmount amount
    ) {
        
        this.position = position;
        
        this.label = label;
        
        this.depositor = depositor;
        
        this.leafIndex = leafIndex;
        
        this.excluded = excluded;
        
        this.excludeRef = excludeRef;
        
        this.amount = amount;
    }
    
    public long position() {
        return this.position;
    }
    
    public java.lang.String label() {
        return this.label;
    }
    
    public java.lang.String depositor() {
        return this.depositor;
    }
    
    public long leafIndex() {
        return this.leafIndex;
    }
    
    public boolean excluded() {
        return this.excluded;
    }
    
    public java.lang.String excludeRef() {
        return this.excludeRef;
    }
    
    public ZetherAnonAuditAmount amount() {
        return this.amount;
    }
    public void setPosition(long position) {
        this.position = position;
    }
    public void setLabel(java.lang.String label) {
        this.label = label;
    }
    public void setDepositor(java.lang.String depositor) {
        this.depositor = depositor;
    }
    public void setLeafIndex(long leafIndex) {
        this.leafIndex = leafIndex;
    }
    public void setExcluded(boolean excluded) {
        this.excluded = excluded;
    }
    public void setExcludeRef(java.lang.String excludeRef) {
        this.excludeRef = excludeRef;
    }
    public void setAmount(ZetherAnonAuditAmount amount) {
        this.amount = amount;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof ZetherAnonAuditDeposit) {
            ZetherAnonAuditDeposit t = (ZetherAnonAuditDeposit) other;
            return (
              position == t.position && 
              
              java.util.Objects.equals(label, t.label) && 
              
              java.util.Objects.equals(depositor, t.depositor) && 
              
              leafIndex == t.leafIndex && 
              
              excluded == t.excluded && 
              
              java.util.Objects.equals(excludeRef, t.excludeRef) && 
              
              java.util.Objects.equals(amount, t.amount)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.lang.Long.hashCode(position);
        result = 31 * result + java.util.Objects.hashCode(label);
        result = 31 * result + java.util.Objects.hashCode(depositor);
        result = 31 * result + java.lang.Long.hashCode(leafIndex);
        result = 31 * result + java.lang.Boolean.hashCode(excluded);
        result = 31 * result + java.util.Objects.hashCode(excludeRef);
        result = 31 * result + java.util.Objects.hashCode(amount);
        return result;
    }

    
    
    

}


