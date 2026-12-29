package uniffi.scaas_sdk;

/**
 * The payment KEM families a registration publishes a key of (ZAP-0077): private receiving is on by default, each family may
 * be switched off (its key is then published at the first receive).
 */
public class PaymentKemAttrs {
    private boolean zetherPool;
    private boolean pqzPool;

    public PaymentKemAttrs(
        boolean zetherPool, 
        boolean pqzPool
    ) {
        
        this.zetherPool = zetherPool;
        
        this.pqzPool = pqzPool;
    }
    
    public boolean zetherPool() {
        return this.zetherPool;
    }
    
    public boolean pqzPool() {
        return this.pqzPool;
    }
    public void setZetherPool(boolean zetherPool) {
        this.zetherPool = zetherPool;
    }
    public void setPqzPool(boolean pqzPool) {
        this.pqzPool = pqzPool;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof PaymentKemAttrs) {
            PaymentKemAttrs t = (PaymentKemAttrs) other;
            return (
              zetherPool == t.zetherPool && 
              
              pqzPool == t.pqzPool
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.lang.Boolean.hashCode(zetherPool);
        result = 31 * result + java.lang.Boolean.hashCode(pqzPool);
        return result;
    }

    
    
    

}


