package uniffi.scaas_sdk;

/**
 * What one member's wallet made of a group's public deposit ([`super::Confidential::zether_anon_deposit_propose`]): with the
 * fields of the request it was built from, all another signer needs to prepare the same one. It is handed to the group's
 * members over their own transport. Before the deposit lands a stranger who holds it can link the group to the coming
 * deposit: `right_pair`, `salt`, `label`, `leaf` and `delivery` are the very words the chain then shows, `nonce` counts the group's
 * public deposits, and `builder` names a person or a device. It holds no opening and no secret, and it is not the
 * attestation: it proves nothing of who built it or whom it pays.
 */
public class ZetherAnonGroupDeposit {
    /**
     * the depositor's `poolNonce` it was built at
     */
    private long nonce;
    private java.lang.String rightPair;
    private java.lang.String salt;
    private ZetherAnonDelivery delivery;
    /**
     * the deposit's label and the note's leaf as the builder states them; every call derives both again from the public
     * fields and refuses another of either (`LeafMismatch`)
     */
    private java.lang.String label;
    private java.lang.String leaf;
    /**
     * on a group-key UA, how the builder calls itself: shown as a statement that is not verified. None on an `msig`, whose
     * builder the attestation names
     */
    private java.lang.String builder;

    public ZetherAnonGroupDeposit(
        long nonce, 
        java.lang.String rightPair, 
        java.lang.String salt, 
        ZetherAnonDelivery delivery, 
        java.lang.String label, 
        java.lang.String leaf, 
        java.lang.String builder
    ) {
        
        this.nonce = nonce;
        
        this.rightPair = rightPair;
        
        this.salt = salt;
        
        this.delivery = delivery;
        
        this.label = label;
        
        this.leaf = leaf;
        
        this.builder = builder;
    }
    
    public long nonce() {
        return this.nonce;
    }
    
    public java.lang.String rightPair() {
        return this.rightPair;
    }
    
    public java.lang.String salt() {
        return this.salt;
    }
    
    public ZetherAnonDelivery delivery() {
        return this.delivery;
    }
    
    public java.lang.String label() {
        return this.label;
    }
    
    public java.lang.String leaf() {
        return this.leaf;
    }
    
    public java.lang.String builder() {
        return this.builder;
    }
    public void setNonce(long nonce) {
        this.nonce = nonce;
    }
    public void setRightPair(java.lang.String rightPair) {
        this.rightPair = rightPair;
    }
    public void setSalt(java.lang.String salt) {
        this.salt = salt;
    }
    public void setDelivery(ZetherAnonDelivery delivery) {
        this.delivery = delivery;
    }
    public void setLabel(java.lang.String label) {
        this.label = label;
    }
    public void setLeaf(java.lang.String leaf) {
        this.leaf = leaf;
    }
    public void setBuilder(java.lang.String builder) {
        this.builder = builder;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof ZetherAnonGroupDeposit) {
            ZetherAnonGroupDeposit t = (ZetherAnonGroupDeposit) other;
            return (
              nonce == t.nonce && 
              
              java.util.Objects.equals(rightPair, t.rightPair) && 
              
              java.util.Objects.equals(salt, t.salt) && 
              
              java.util.Objects.equals(delivery, t.delivery) && 
              
              java.util.Objects.equals(label, t.label) && 
              
              java.util.Objects.equals(leaf, t.leaf) && 
              
              java.util.Objects.equals(builder, t.builder)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.lang.Long.hashCode(nonce);
        result = 31 * result + java.util.Objects.hashCode(rightPair);
        result = 31 * result + java.util.Objects.hashCode(salt);
        result = 31 * result + java.util.Objects.hashCode(delivery);
        result = 31 * result + java.util.Objects.hashCode(label);
        result = 31 * result + java.util.Objects.hashCode(leaf);
        result = 31 * result + java.util.Objects.hashCode(builder);
        return result;
    }

    
    
    

}


