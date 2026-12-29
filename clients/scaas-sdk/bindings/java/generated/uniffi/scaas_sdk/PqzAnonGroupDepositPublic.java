package uniffi.scaas_sdk;

/**
 * What a member's wallet made of its `msig`'s public deposit; the rest of the struct is the request's own.
 */
public class PqzAnonGroupDepositPublic {
    /**
     * the nonce of the `msig` on the request's batch, decimal
     */
    private java.lang.String nonce;
    private java.lang.String salt;
    /**
     * `0x` + 128 hex
     */
    private java.lang.String precommitment;
    private PqzAnonDelivery delivery;

    public PqzAnonGroupDepositPublic(
        java.lang.String nonce, 
        java.lang.String salt, 
        java.lang.String precommitment, 
        PqzAnonDelivery delivery
    ) {
        
        this.nonce = nonce;
        
        this.salt = salt;
        
        this.precommitment = precommitment;
        
        this.delivery = delivery;
    }
    
    public java.lang.String nonce() {
        return this.nonce;
    }
    
    public java.lang.String salt() {
        return this.salt;
    }
    
    public java.lang.String precommitment() {
        return this.precommitment;
    }
    
    public PqzAnonDelivery delivery() {
        return this.delivery;
    }
    public void setNonce(java.lang.String nonce) {
        this.nonce = nonce;
    }
    public void setSalt(java.lang.String salt) {
        this.salt = salt;
    }
    public void setPrecommitment(java.lang.String precommitment) {
        this.precommitment = precommitment;
    }
    public void setDelivery(PqzAnonDelivery delivery) {
        this.delivery = delivery;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof PqzAnonGroupDepositPublic) {
            PqzAnonGroupDepositPublic t = (PqzAnonGroupDepositPublic) other;
            return (
              java.util.Objects.equals(nonce, t.nonce) && 
              
              java.util.Objects.equals(salt, t.salt) && 
              
              java.util.Objects.equals(precommitment, t.precommitment) && 
              
              java.util.Objects.equals(delivery, t.delivery)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(nonce);
        result = 31 * result + java.util.Objects.hashCode(salt);
        result = 31 * result + java.util.Objects.hashCode(precommitment);
        result = 31 * result + java.util.Objects.hashCode(delivery);
        return result;
    }

    
    
    

}


