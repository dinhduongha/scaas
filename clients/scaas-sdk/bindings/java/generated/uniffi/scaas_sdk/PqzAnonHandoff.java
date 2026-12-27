package uniffi.scaas_sdk;

/**
 * What a submitter kept of its step-2 job and hands the depositor (PQP-0094): public data, none of it trusted.
 */
public class PqzAnonHandoff {
    /**
     * the step-2 struct: its deposit, its leaf (`0x` + 128 hex) and its last block
     */
    private long depositNo;
    private java.lang.String leaf;
    private long validUntilBlock;
    /**
     * `0x` + hex, and the hash of each
     */
    private java.lang.String statement;
    private java.lang.String proof;
    private java.lang.String statementHash;
    private java.lang.String proofHash;
    /**
     * the token's verifier (`0x` + 64 hex) and its epoch as the submitter read them
     */
    private java.lang.String verifier;
    private int pqzVerifierEpoch;
    private java.util.List<PqzAnonAskedSigner> signers;
    /**
     * the last one the submitter posted for this job: the parts held for it count on
     */
    private java.lang.Long verdictValidUntil;
    /**
     * the submitter's own name of its job, given back as it is
     */
    private java.lang.String origin;

    public PqzAnonHandoff(
        long depositNo, 
        java.lang.String leaf, 
        long validUntilBlock, 
        java.lang.String statement, 
        java.lang.String proof, 
        java.lang.String statementHash, 
        java.lang.String proofHash, 
        java.lang.String verifier, 
        int pqzVerifierEpoch, 
        java.util.List<PqzAnonAskedSigner> signers, 
        java.lang.Long verdictValidUntil, 
        java.lang.String origin
    ) {
        
        this.depositNo = depositNo;
        
        this.leaf = leaf;
        
        this.validUntilBlock = validUntilBlock;
        
        this.statement = statement;
        
        this.proof = proof;
        
        this.statementHash = statementHash;
        
        this.proofHash = proofHash;
        
        this.verifier = verifier;
        
        this.pqzVerifierEpoch = pqzVerifierEpoch;
        
        this.signers = signers;
        
        this.verdictValidUntil = verdictValidUntil;
        
        this.origin = origin;
    }
    
    public long depositNo() {
        return this.depositNo;
    }
    
    public java.lang.String leaf() {
        return this.leaf;
    }
    
    public long validUntilBlock() {
        return this.validUntilBlock;
    }
    
    public java.lang.String statement() {
        return this.statement;
    }
    
    public java.lang.String proof() {
        return this.proof;
    }
    
    public java.lang.String statementHash() {
        return this.statementHash;
    }
    
    public java.lang.String proofHash() {
        return this.proofHash;
    }
    
    public java.lang.String verifier() {
        return this.verifier;
    }
    
    public int pqzVerifierEpoch() {
        return this.pqzVerifierEpoch;
    }
    
    public java.util.List<PqzAnonAskedSigner> signers() {
        return this.signers;
    }
    
    public java.lang.Long verdictValidUntil() {
        return this.verdictValidUntil;
    }
    
    public java.lang.String origin() {
        return this.origin;
    }
    public void setDepositNo(long depositNo) {
        this.depositNo = depositNo;
    }
    public void setLeaf(java.lang.String leaf) {
        this.leaf = leaf;
    }
    public void setValidUntilBlock(long validUntilBlock) {
        this.validUntilBlock = validUntilBlock;
    }
    public void setStatement(java.lang.String statement) {
        this.statement = statement;
    }
    public void setProof(java.lang.String proof) {
        this.proof = proof;
    }
    public void setStatementHash(java.lang.String statementHash) {
        this.statementHash = statementHash;
    }
    public void setProofHash(java.lang.String proofHash) {
        this.proofHash = proofHash;
    }
    public void setVerifier(java.lang.String verifier) {
        this.verifier = verifier;
    }
    public void setPqzVerifierEpoch(int pqzVerifierEpoch) {
        this.pqzVerifierEpoch = pqzVerifierEpoch;
    }
    public void setSigners(java.util.List<PqzAnonAskedSigner> signers) {
        this.signers = signers;
    }
    public void setVerdictValidUntil(java.lang.Long verdictValidUntil) {
        this.verdictValidUntil = verdictValidUntil;
    }
    public void setOrigin(java.lang.String origin) {
        this.origin = origin;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof PqzAnonHandoff) {
            PqzAnonHandoff t = (PqzAnonHandoff) other;
            return (
              depositNo == t.depositNo && 
              
              java.util.Objects.equals(leaf, t.leaf) && 
              
              validUntilBlock == t.validUntilBlock && 
              
              java.util.Objects.equals(statement, t.statement) && 
              
              java.util.Objects.equals(proof, t.proof) && 
              
              java.util.Objects.equals(statementHash, t.statementHash) && 
              
              java.util.Objects.equals(proofHash, t.proofHash) && 
              
              java.util.Objects.equals(verifier, t.verifier) && 
              
              pqzVerifierEpoch == t.pqzVerifierEpoch && 
              
              java.util.Objects.equals(signers, t.signers) && 
              
              java.util.Objects.equals(verdictValidUntil, t.verdictValidUntil) && 
              
              java.util.Objects.equals(origin, t.origin)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.lang.Long.hashCode(depositNo);
        result = 31 * result + java.util.Objects.hashCode(leaf);
        result = 31 * result + java.lang.Long.hashCode(validUntilBlock);
        result = 31 * result + java.util.Objects.hashCode(statement);
        result = 31 * result + java.util.Objects.hashCode(proof);
        result = 31 * result + java.util.Objects.hashCode(statementHash);
        result = 31 * result + java.util.Objects.hashCode(proofHash);
        result = 31 * result + java.util.Objects.hashCode(verifier);
        result = 31 * result + java.lang.Integer.hashCode(pqzVerifierEpoch);
        result = 31 * result + java.util.Objects.hashCode(signers);
        result = 31 * result + java.util.Objects.hashCode(verdictValidUntil);
        result = 31 * result + java.util.Objects.hashCode(origin);
        return result;
    }

    
    
    

}


