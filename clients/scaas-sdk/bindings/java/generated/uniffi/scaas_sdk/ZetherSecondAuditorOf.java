package uniffi.scaas_sdk;

/**
 * The second auditor a payment names, as its receiver reads it out of the record. A receiver compares it with the one it agreed on, before
 * it delivers: another one, or none, is told apart here alone.
 */
public class ZetherSecondAuditorOf {
    private java.lang.String ua;
    /**
     * the token's own auditor has its copy too
     */
    private boolean stateCopy;
    /**
     * the payment's reference, 32 bytes; 0: the payer gave none
     */
    private java.lang.String payId;

    public ZetherSecondAuditorOf(
        java.lang.String ua, 
        boolean stateCopy, 
        java.lang.String payId
    ) {
        
        this.ua = ua;
        
        this.stateCopy = stateCopy;
        
        this.payId = payId;
    }
    
    public java.lang.String ua() {
        return this.ua;
    }
    
    public boolean stateCopy() {
        return this.stateCopy;
    }
    
    public java.lang.String payId() {
        return this.payId;
    }
    public void setUa(java.lang.String ua) {
        this.ua = ua;
    }
    public void setStateCopy(boolean stateCopy) {
        this.stateCopy = stateCopy;
    }
    public void setPayId(java.lang.String payId) {
        this.payId = payId;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof ZetherSecondAuditorOf) {
            ZetherSecondAuditorOf t = (ZetherSecondAuditorOf) other;
            return (
              java.util.Objects.equals(ua, t.ua) && 
              
              stateCopy == t.stateCopy && 
              
              java.util.Objects.equals(payId, t.payId)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(ua);
        result = 31 * result + java.lang.Boolean.hashCode(stateCopy);
        result = 31 * result + java.util.Objects.hashCode(payId);
        return result;
    }

    
    
    

}


