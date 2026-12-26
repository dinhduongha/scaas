package uniffi.scaas_sdk;

/**
 * What a registration carries besides the key (spec §7): the PQZ key with its `R_REG` proof, the KEM key (version 0).
 */
public class RegisterAttrs {
    private boolean pqzKey;
    private boolean kem;
    /**
     * the payment KEM families published with the registration (ZAP-0077): both by default
     */
    private PaymentKemAttrs paymentKem;

    public RegisterAttrs(
        boolean pqzKey, 
        boolean kem, 
        PaymentKemAttrs paymentKem
    ) {
        
        this.pqzKey = pqzKey;
        
        this.kem = kem;
        
        this.paymentKem = paymentKem;
    }
    
    public boolean pqzKey() {
        return this.pqzKey;
    }
    
    public boolean kem() {
        return this.kem;
    }
    
    public PaymentKemAttrs paymentKem() {
        return this.paymentKem;
    }
    public void setPqzKey(boolean pqzKey) {
        this.pqzKey = pqzKey;
    }
    public void setKem(boolean kem) {
        this.kem = kem;
    }
    public void setPaymentKem(PaymentKemAttrs paymentKem) {
        this.paymentKem = paymentKem;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof RegisterAttrs) {
            RegisterAttrs t = (RegisterAttrs) other;
            return (
              pqzKey == t.pqzKey && 
              
              kem == t.kem && 
              
              java.util.Objects.equals(paymentKem, t.paymentKem)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.lang.Boolean.hashCode(pqzKey);
        result = 31 * result + java.lang.Boolean.hashCode(kem);
        result = 31 * result + java.util.Objects.hashCode(paymentKem);
        return result;
    }

    
    
    

}


