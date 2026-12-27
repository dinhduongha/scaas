package uniffi.scaas_sdk;

/**
 * One leg of a taxed payment as the auditor sees it, as `ZetherAnonAuditLeg`.
 */
public class ZetherAnonAuditLegValue {
    /**
     * the account it is paid to, `0x` + 64 hex
     */
    private java.lang.String to;
    private ZetherAnonAuditLegAmount amount;

    public ZetherAnonAuditLegValue(
        java.lang.String to, 
        ZetherAnonAuditLegAmount amount
    ) {
        
        this.to = to;
        
        this.amount = amount;
    }
    
    public java.lang.String to() {
        return this.to;
    }
    
    public ZetherAnonAuditLegAmount amount() {
        return this.amount;
    }
    public void setTo(java.lang.String to) {
        this.to = to;
    }
    public void setAmount(ZetherAnonAuditLegAmount amount) {
        this.amount = amount;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof ZetherAnonAuditLegValue) {
            ZetherAnonAuditLegValue t = (ZetherAnonAuditLegValue) other;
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


