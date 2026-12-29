package uniffi.scaas_sdk;

/**
 * What a member's wallet made of its `msig`'s hidden deposit; the rest of the operation is the request's own.
 */
public class PqzAnonGroupDepositHidden {
    /**
     * the nonce of the `msig` on the request's batch, decimal
     */
    private java.lang.String nonce;
    /**
     * the debit's statement and its proof
     */
    private java.lang.String statement;
    private java.lang.String proof;
    private java.lang.String ownTag;
    /**
     * the salt and the sealed memo; empty where the token's disclosure is by a bundle
     */
    private java.lang.String memo;
    /**
     * `0x` + 128 hex
     */
    private java.lang.String commitment;
    private PqzAnonDelivery delivery;

    public PqzAnonGroupDepositHidden(
        java.lang.String nonce, 
        java.lang.String statement, 
        java.lang.String proof, 
        java.lang.String ownTag, 
        java.lang.String memo, 
        java.lang.String commitment, 
        PqzAnonDelivery delivery
    ) {
        
        this.nonce = nonce;
        
        this.statement = statement;
        
        this.proof = proof;
        
        this.ownTag = ownTag;
        
        this.memo = memo;
        
        this.commitment = commitment;
        
        this.delivery = delivery;
    }
    
    public java.lang.String nonce() {
        return this.nonce;
    }
    
    public java.lang.String statement() {
        return this.statement;
    }
    
    public java.lang.String proof() {
        return this.proof;
    }
    
    public java.lang.String ownTag() {
        return this.ownTag;
    }
    
    public java.lang.String memo() {
        return this.memo;
    }
    
    public java.lang.String commitment() {
        return this.commitment;
    }
    
    public PqzAnonDelivery delivery() {
        return this.delivery;
    }
    public void setNonce(java.lang.String nonce) {
        this.nonce = nonce;
    }
    public void setStatement(java.lang.String statement) {
        this.statement = statement;
    }
    public void setProof(java.lang.String proof) {
        this.proof = proof;
    }
    public void setOwnTag(java.lang.String ownTag) {
        this.ownTag = ownTag;
    }
    public void setMemo(java.lang.String memo) {
        this.memo = memo;
    }
    public void setCommitment(java.lang.String commitment) {
        this.commitment = commitment;
    }
    public void setDelivery(PqzAnonDelivery delivery) {
        this.delivery = delivery;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof PqzAnonGroupDepositHidden) {
            PqzAnonGroupDepositHidden t = (PqzAnonGroupDepositHidden) other;
            return (
              java.util.Objects.equals(nonce, t.nonce) && 
              
              java.util.Objects.equals(statement, t.statement) && 
              
              java.util.Objects.equals(proof, t.proof) && 
              
              java.util.Objects.equals(ownTag, t.ownTag) && 
              
              java.util.Objects.equals(memo, t.memo) && 
              
              java.util.Objects.equals(commitment, t.commitment) && 
              
              java.util.Objects.equals(delivery, t.delivery)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(nonce);
        result = 31 * result + java.util.Objects.hashCode(statement);
        result = 31 * result + java.util.Objects.hashCode(proof);
        result = 31 * result + java.util.Objects.hashCode(ownTag);
        result = 31 * result + java.util.Objects.hashCode(memo);
        result = 31 * result + java.util.Objects.hashCode(commitment);
        result = 31 * result + java.util.Objects.hashCode(delivery);
        return result;
    }

    
    
    

}


