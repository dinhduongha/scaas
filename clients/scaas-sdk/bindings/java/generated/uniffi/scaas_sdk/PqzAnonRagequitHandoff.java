package uniffi.scaas_sdk;

/**
 * What the owner hands to the depositor: the `PqzPoolRagequit` it proved over, every field, and the proof (PQP-0116).
 */
public class PqzAnonRagequitHandoff {
    private java.lang.String chainUid;
    private java.lang.String token;
    private java.lang.String depositor;
    private long depositNo;
    private int leafIndex;
    /**
     * `0x` + 128 hex
     */
    private java.lang.String nullifier;
    /**
     * 1, the public one
     */
    private byte payout;
    private java.lang.String amount;
    private long keyVersion;
    private java.lang.String salt;
    private java.lang.String openingsHash;
    private long validUntilBlock;
    private java.lang.String proof;

    public PqzAnonRagequitHandoff(
        java.lang.String chainUid, 
        java.lang.String token, 
        java.lang.String depositor, 
        long depositNo, 
        int leafIndex, 
        java.lang.String nullifier, 
        byte payout, 
        java.lang.String amount, 
        long keyVersion, 
        java.lang.String salt, 
        java.lang.String openingsHash, 
        long validUntilBlock, 
        java.lang.String proof
    ) {
        
        this.chainUid = chainUid;
        
        this.token = token;
        
        this.depositor = depositor;
        
        this.depositNo = depositNo;
        
        this.leafIndex = leafIndex;
        
        this.nullifier = nullifier;
        
        this.payout = payout;
        
        this.amount = amount;
        
        this.keyVersion = keyVersion;
        
        this.salt = salt;
        
        this.openingsHash = openingsHash;
        
        this.validUntilBlock = validUntilBlock;
        
        this.proof = proof;
    }
    
    public java.lang.String chainUid() {
        return this.chainUid;
    }
    
    public java.lang.String token() {
        return this.token;
    }
    
    public java.lang.String depositor() {
        return this.depositor;
    }
    
    public long depositNo() {
        return this.depositNo;
    }
    
    public int leafIndex() {
        return this.leafIndex;
    }
    
    public java.lang.String nullifier() {
        return this.nullifier;
    }
    
    public byte payout() {
        return this.payout;
    }
    
    public java.lang.String amount() {
        return this.amount;
    }
    
    public long keyVersion() {
        return this.keyVersion;
    }
    
    public java.lang.String salt() {
        return this.salt;
    }
    
    public java.lang.String openingsHash() {
        return this.openingsHash;
    }
    
    public long validUntilBlock() {
        return this.validUntilBlock;
    }
    
    public java.lang.String proof() {
        return this.proof;
    }
    public void setChainUid(java.lang.String chainUid) {
        this.chainUid = chainUid;
    }
    public void setToken(java.lang.String token) {
        this.token = token;
    }
    public void setDepositor(java.lang.String depositor) {
        this.depositor = depositor;
    }
    public void setDepositNo(long depositNo) {
        this.depositNo = depositNo;
    }
    public void setLeafIndex(int leafIndex) {
        this.leafIndex = leafIndex;
    }
    public void setNullifier(java.lang.String nullifier) {
        this.nullifier = nullifier;
    }
    public void setPayout(byte payout) {
        this.payout = payout;
    }
    public void setAmount(java.lang.String amount) {
        this.amount = amount;
    }
    public void setKeyVersion(long keyVersion) {
        this.keyVersion = keyVersion;
    }
    public void setSalt(java.lang.String salt) {
        this.salt = salt;
    }
    public void setOpeningsHash(java.lang.String openingsHash) {
        this.openingsHash = openingsHash;
    }
    public void setValidUntilBlock(long validUntilBlock) {
        this.validUntilBlock = validUntilBlock;
    }
    public void setProof(java.lang.String proof) {
        this.proof = proof;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof PqzAnonRagequitHandoff) {
            PqzAnonRagequitHandoff t = (PqzAnonRagequitHandoff) other;
            return (
              java.util.Objects.equals(chainUid, t.chainUid) && 
              
              java.util.Objects.equals(token, t.token) && 
              
              java.util.Objects.equals(depositor, t.depositor) && 
              
              depositNo == t.depositNo && 
              
              leafIndex == t.leafIndex && 
              
              java.util.Objects.equals(nullifier, t.nullifier) && 
              
              payout == t.payout && 
              
              java.util.Objects.equals(amount, t.amount) && 
              
              keyVersion == t.keyVersion && 
              
              java.util.Objects.equals(salt, t.salt) && 
              
              java.util.Objects.equals(openingsHash, t.openingsHash) && 
              
              validUntilBlock == t.validUntilBlock && 
              
              java.util.Objects.equals(proof, t.proof)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(chainUid);
        result = 31 * result + java.util.Objects.hashCode(token);
        result = 31 * result + java.util.Objects.hashCode(depositor);
        result = 31 * result + java.lang.Long.hashCode(depositNo);
        result = 31 * result + java.lang.Integer.hashCode(leafIndex);
        result = 31 * result + java.util.Objects.hashCode(nullifier);
        result = 31 * result + java.lang.Byte.hashCode(payout);
        result = 31 * result + java.util.Objects.hashCode(amount);
        result = 31 * result + java.lang.Long.hashCode(keyVersion);
        result = 31 * result + java.util.Objects.hashCode(salt);
        result = 31 * result + java.util.Objects.hashCode(openingsHash);
        result = 31 * result + java.lang.Long.hashCode(validUntilBlock);
        result = 31 * result + java.util.Objects.hashCode(proof);
        return result;
    }

    
    
    

}


