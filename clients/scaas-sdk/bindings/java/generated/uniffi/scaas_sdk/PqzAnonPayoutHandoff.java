package uniffi.scaas_sdk;

/**
 * A verifier request of a payout that its recipient is asked to sign (PQP-0143 point 4): what the spender holds of its operation, public
 * data, none of it trusted.
 */
public class PqzAnonPayoutHandoff {
    /**
     * the token's entry, and its arguments as JSON by their names
     */
    private java.lang.String entry;
    private java.lang.String args;
    /**
     * `0x` + hex, and the hash of each
     */
    private java.lang.String statement;
    private java.lang.String proof;
    private java.lang.String statementHash;
    private java.lang.String proofHash;
    /**
     * the operation's last block
     */
    private long validUntilBlock;
    /**
     * the token's verifier (`0x` + 64 hex) and its epoch as the sender read them
     */
    private java.lang.String verifier;
    private int pqzVerifierEpoch;
    private java.util.List<PqzAnonAskedSigner> signers;
    /**
     * the last one posted for this operation: the parts held for it count on
     */
    private java.lang.Long verdictValidUntil;
    /**
     * the sender's own name of the operation, given back as it is
     */
    private java.lang.String origin;

    public PqzAnonPayoutHandoff(
        java.lang.String entry, 
        java.lang.String args, 
        java.lang.String statement, 
        java.lang.String proof, 
        java.lang.String statementHash, 
        java.lang.String proofHash, 
        long validUntilBlock, 
        java.lang.String verifier, 
        int pqzVerifierEpoch, 
        java.util.List<PqzAnonAskedSigner> signers, 
        java.lang.Long verdictValidUntil, 
        java.lang.String origin
    ) {
        
        this.entry = entry;
        
        this.args = args;
        
        this.statement = statement;
        
        this.proof = proof;
        
        this.statementHash = statementHash;
        
        this.proofHash = proofHash;
        
        this.validUntilBlock = validUntilBlock;
        
        this.verifier = verifier;
        
        this.pqzVerifierEpoch = pqzVerifierEpoch;
        
        this.signers = signers;
        
        this.verdictValidUntil = verdictValidUntil;
        
        this.origin = origin;
    }
    
    public java.lang.String entry() {
        return this.entry;
    }
    
    public java.lang.String args() {
        return this.args;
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
    
    public long validUntilBlock() {
        return this.validUntilBlock;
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
    public void setEntry(java.lang.String entry) {
        this.entry = entry;
    }
    public void setArgs(java.lang.String args) {
        this.args = args;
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
    public void setValidUntilBlock(long validUntilBlock) {
        this.validUntilBlock = validUntilBlock;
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
        if (other instanceof PqzAnonPayoutHandoff) {
            PqzAnonPayoutHandoff t = (PqzAnonPayoutHandoff) other;
            return (
              java.util.Objects.equals(entry, t.entry) && 
              
              java.util.Objects.equals(args, t.args) && 
              
              java.util.Objects.equals(statement, t.statement) && 
              
              java.util.Objects.equals(proof, t.proof) && 
              
              java.util.Objects.equals(statementHash, t.statementHash) && 
              
              java.util.Objects.equals(proofHash, t.proofHash) && 
              
              validUntilBlock == t.validUntilBlock && 
              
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
        result = 31 * result + java.util.Objects.hashCode(entry);
        result = 31 * result + java.util.Objects.hashCode(args);
        result = 31 * result + java.util.Objects.hashCode(statement);
        result = 31 * result + java.util.Objects.hashCode(proof);
        result = 31 * result + java.util.Objects.hashCode(statementHash);
        result = 31 * result + java.util.Objects.hashCode(proofHash);
        result = 31 * result + java.lang.Long.hashCode(validUntilBlock);
        result = 31 * result + java.util.Objects.hashCode(verifier);
        result = 31 * result + java.lang.Integer.hashCode(pqzVerifierEpoch);
        result = 31 * result + java.util.Objects.hashCode(signers);
        result = 31 * result + java.util.Objects.hashCode(verdictValidUntil);
        result = 31 * result + java.util.Objects.hashCode(origin);
        return result;
    }

    
    
    

}


