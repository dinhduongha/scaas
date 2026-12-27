package uniffi.scaas_sdk;

/**
 * What the owner hands to the depositor: the public ragequit fields it proved over, and the proof.
 */
public class ZetherAnonRagequitHandoff {
    private java.lang.String label;
    private long leafIndex;
    private long amount;
    private java.lang.String nullifier;
    private long validUntilBlock;
    /**
     * `0x` + hex
     */
    private java.lang.String proof;

    public ZetherAnonRagequitHandoff(
        java.lang.String label, 
        long leafIndex, 
        long amount, 
        java.lang.String nullifier, 
        long validUntilBlock, 
        java.lang.String proof
    ) {
        
        this.label = label;
        
        this.leafIndex = leafIndex;
        
        this.amount = amount;
        
        this.nullifier = nullifier;
        
        this.validUntilBlock = validUntilBlock;
        
        this.proof = proof;
    }
    
    public java.lang.String label() {
        return this.label;
    }
    
    public long leafIndex() {
        return this.leafIndex;
    }
    
    public long amount() {
        return this.amount;
    }
    
    public java.lang.String nullifier() {
        return this.nullifier;
    }
    
    public long validUntilBlock() {
        return this.validUntilBlock;
    }
    
    public java.lang.String proof() {
        return this.proof;
    }
    public void setLabel(java.lang.String label) {
        this.label = label;
    }
    public void setLeafIndex(long leafIndex) {
        this.leafIndex = leafIndex;
    }
    public void setAmount(long amount) {
        this.amount = amount;
    }
    public void setNullifier(java.lang.String nullifier) {
        this.nullifier = nullifier;
    }
    public void setValidUntilBlock(long validUntilBlock) {
        this.validUntilBlock = validUntilBlock;
    }
    public void setProof(java.lang.String proof) {
        this.proof = proof;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof ZetherAnonRagequitHandoff) {
            ZetherAnonRagequitHandoff t = (ZetherAnonRagequitHandoff) other;
            return (
              java.util.Objects.equals(label, t.label) && 
              
              leafIndex == t.leafIndex && 
              
              amount == t.amount && 
              
              java.util.Objects.equals(nullifier, t.nullifier) && 
              
              validUntilBlock == t.validUntilBlock && 
              
              java.util.Objects.equals(proof, t.proof)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(label);
        result = 31 * result + java.lang.Long.hashCode(leafIndex);
        result = 31 * result + java.lang.Long.hashCode(amount);
        result = 31 * result + java.util.Objects.hashCode(nullifier);
        result = 31 * result + java.lang.Long.hashCode(validUntilBlock);
        result = 31 * result + java.util.Objects.hashCode(proof);
        return result;
    }

    
    
    

}


