package uniffi.scaas_sdk;

/**
 * `pqz_anon_deposit_public`: a public denomination of the depositor's own balance into the pool.
 */
public class PqzAnonDepositPublic {
    /**
     * the open set whose pool keys the note is of
     */
    private java.lang.String seed;
    /**
     * the depositor's key: a UA's own, or an `msig` that may hold a PQZ key
     */
    private KeyRef key;
    private java.lang.String chain;
    private java.lang.String token;
    private java.lang.String denomination;
    /**
     * none: a deposit for oneself
     */
    private AnonPayee payee;
    /**
     * the payee's terms the person confirmed; with a payee alone
     */
    private AnonPayeeTerms confirmed;
    /**
     * the nonce batch of the depositor's UA; none: 0
     */
    private java.lang.String batch;
    private long validUntilBlock;
    /**
     * of an `msig`: what its building member's wallet made ([`Confidential::pqz_anon_deposit_public_propose`])
     */
    private PqzAnonGroupDepositPublic group;
    /**
     * of an `msig`: that member's attestation of this deposit ([`Confidential::pqz_anon_custody_attest`])
     */
    private PqzAnonCustodyAttestation attestation;

    public PqzAnonDepositPublic(
        java.lang.String seed, 
        KeyRef key, 
        java.lang.String chain, 
        java.lang.String token, 
        java.lang.String denomination, 
        AnonPayee payee, 
        AnonPayeeTerms confirmed, 
        java.lang.String batch, 
        long validUntilBlock, 
        PqzAnonGroupDepositPublic group, 
        PqzAnonCustodyAttestation attestation
    ) {
        
        this.seed = seed;
        
        this.key = key;
        
        this.chain = chain;
        
        this.token = token;
        
        this.denomination = denomination;
        
        this.payee = payee;
        
        this.confirmed = confirmed;
        
        this.batch = batch;
        
        this.validUntilBlock = validUntilBlock;
        
        this.group = group;
        
        this.attestation = attestation;
    }
    
    public java.lang.String seed() {
        return this.seed;
    }
    
    public KeyRef key() {
        return this.key;
    }
    
    public java.lang.String chain() {
        return this.chain;
    }
    
    public java.lang.String token() {
        return this.token;
    }
    
    public java.lang.String denomination() {
        return this.denomination;
    }
    
    public AnonPayee payee() {
        return this.payee;
    }
    
    public AnonPayeeTerms confirmed() {
        return this.confirmed;
    }
    
    public java.lang.String batch() {
        return this.batch;
    }
    
    public long validUntilBlock() {
        return this.validUntilBlock;
    }
    
    public PqzAnonGroupDepositPublic group() {
        return this.group;
    }
    
    public PqzAnonCustodyAttestation attestation() {
        return this.attestation;
    }
    public void setSeed(java.lang.String seed) {
        this.seed = seed;
    }
    public void setKey(KeyRef key) {
        this.key = key;
    }
    public void setChain(java.lang.String chain) {
        this.chain = chain;
    }
    public void setToken(java.lang.String token) {
        this.token = token;
    }
    public void setDenomination(java.lang.String denomination) {
        this.denomination = denomination;
    }
    public void setPayee(AnonPayee payee) {
        this.payee = payee;
    }
    public void setConfirmed(AnonPayeeTerms confirmed) {
        this.confirmed = confirmed;
    }
    public void setBatch(java.lang.String batch) {
        this.batch = batch;
    }
    public void setValidUntilBlock(long validUntilBlock) {
        this.validUntilBlock = validUntilBlock;
    }
    public void setGroup(PqzAnonGroupDepositPublic group) {
        this.group = group;
    }
    public void setAttestation(PqzAnonCustodyAttestation attestation) {
        this.attestation = attestation;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof PqzAnonDepositPublic) {
            PqzAnonDepositPublic t = (PqzAnonDepositPublic) other;
            return (
              java.util.Objects.equals(seed, t.seed) && 
              
              java.util.Objects.equals(key, t.key) && 
              
              java.util.Objects.equals(chain, t.chain) && 
              
              java.util.Objects.equals(token, t.token) && 
              
              java.util.Objects.equals(denomination, t.denomination) && 
              
              java.util.Objects.equals(payee, t.payee) && 
              
              java.util.Objects.equals(confirmed, t.confirmed) && 
              
              java.util.Objects.equals(batch, t.batch) && 
              
              validUntilBlock == t.validUntilBlock && 
              
              java.util.Objects.equals(group, t.group) && 
              
              java.util.Objects.equals(attestation, t.attestation)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(seed);
        result = 31 * result + java.util.Objects.hashCode(key);
        result = 31 * result + java.util.Objects.hashCode(chain);
        result = 31 * result + java.util.Objects.hashCode(token);
        result = 31 * result + java.util.Objects.hashCode(denomination);
        result = 31 * result + java.util.Objects.hashCode(payee);
        result = 31 * result + java.util.Objects.hashCode(confirmed);
        result = 31 * result + java.util.Objects.hashCode(batch);
        result = 31 * result + java.lang.Long.hashCode(validUntilBlock);
        result = 31 * result + java.util.Objects.hashCode(group);
        result = 31 * result + java.util.Objects.hashCode(attestation);
        return result;
    }

    
    
    

}


