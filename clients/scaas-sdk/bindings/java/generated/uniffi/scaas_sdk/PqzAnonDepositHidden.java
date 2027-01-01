package uniffi.scaas_sdk;

/**
 * `pqz_anon_deposit_hidden`: `amount` of the depositor's hidden balance into the pool.
 */
public class PqzAnonDepositHidden {
    /**
     * the open set whose pool keys the note is of
     */
    private java.lang.String seed;
    /**
     * the depositor's key: a UA's own, or an `msig` that may hold a PQZ key
     */
    private KeyRef key;
    private long keyVersion;
    private java.lang.String chain;
    private java.lang.String token;
    private java.lang.String amount;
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
    private Envelope envelope;
    /**
     * the holder's word on the exposure of its key of `token`, on a token of its own key without the opening alone: step 1 decrypts
     * its balance under that key. Shown to the holder before; none: not given
     */
    private AcceptPqzTokenKeyExposure acceptTokenKeyExposure;
    /**
     * the user's own native account, a path only of the steps `own_steps` names
     */
    private KeyRef payer;
    /**
     * which of the deposit's two transactions the person chose `payer` to send, in place of a gateway (PQP-0093 "The own account"). Of
     * step 2 it counts as a path only where its quote passes both caps, and sends it on a new choice in
     * [`Confidential::pqz_anon_deposit_complete`]. None: `payer` is no path
     */
    private PqzAnonOwnSteps ownSteps;
    /**
     * the confirmation that names that account, beside `own_steps`
     */
    private ConfirmPayerLink ownLink;
    /**
     * the app hands step 2 to a job-API submitter
     */
    private boolean submitter;
    /**
     * of an `msig`: what its building member's wallet made ([`Confidential::pqz_anon_deposit_hidden_propose`])
     */
    private PqzAnonGroupDepositHidden group;
    /**
     * of an `msig`: that member's attestation of this deposit ([`Confidential::pqz_anon_custody_attest`])
     */
    private PqzAnonCustodyAttestation attestation;

    public PqzAnonDepositHidden(
        java.lang.String seed, 
        KeyRef key, 
        long keyVersion, 
        java.lang.String chain, 
        java.lang.String token, 
        java.lang.String amount, 
        AnonPayee payee, 
        AnonPayeeTerms confirmed, 
        java.lang.String batch, 
        long validUntilBlock, 
        Envelope envelope, 
        AcceptPqzTokenKeyExposure acceptTokenKeyExposure, 
        KeyRef payer, 
        PqzAnonOwnSteps ownSteps, 
        ConfirmPayerLink ownLink, 
        boolean submitter, 
        PqzAnonGroupDepositHidden group, 
        PqzAnonCustodyAttestation attestation
    ) {
        
        this.seed = seed;
        
        this.key = key;
        
        this.keyVersion = keyVersion;
        
        this.chain = chain;
        
        this.token = token;
        
        this.amount = amount;
        
        this.payee = payee;
        
        this.confirmed = confirmed;
        
        this.batch = batch;
        
        this.validUntilBlock = validUntilBlock;
        
        this.envelope = envelope;
        
        this.acceptTokenKeyExposure = acceptTokenKeyExposure;
        
        this.payer = payer;
        
        this.ownSteps = ownSteps;
        
        this.ownLink = ownLink;
        
        this.submitter = submitter;
        
        this.group = group;
        
        this.attestation = attestation;
    }
    
    public java.lang.String seed() {
        return this.seed;
    }
    
    public KeyRef key() {
        return this.key;
    }
    
    public long keyVersion() {
        return this.keyVersion;
    }
    
    public java.lang.String chain() {
        return this.chain;
    }
    
    public java.lang.String token() {
        return this.token;
    }
    
    public java.lang.String amount() {
        return this.amount;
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
    
    public Envelope envelope() {
        return this.envelope;
    }
    
    public AcceptPqzTokenKeyExposure acceptTokenKeyExposure() {
        return this.acceptTokenKeyExposure;
    }
    
    public KeyRef payer() {
        return this.payer;
    }
    
    public PqzAnonOwnSteps ownSteps() {
        return this.ownSteps;
    }
    
    public ConfirmPayerLink ownLink() {
        return this.ownLink;
    }
    
    public boolean submitter() {
        return this.submitter;
    }
    
    public PqzAnonGroupDepositHidden group() {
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
    public void setKeyVersion(long keyVersion) {
        this.keyVersion = keyVersion;
    }
    public void setChain(java.lang.String chain) {
        this.chain = chain;
    }
    public void setToken(java.lang.String token) {
        this.token = token;
    }
    public void setAmount(java.lang.String amount) {
        this.amount = amount;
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
    public void setEnvelope(Envelope envelope) {
        this.envelope = envelope;
    }
    public void setAcceptTokenKeyExposure(AcceptPqzTokenKeyExposure acceptTokenKeyExposure) {
        this.acceptTokenKeyExposure = acceptTokenKeyExposure;
    }
    public void setPayer(KeyRef payer) {
        this.payer = payer;
    }
    public void setOwnSteps(PqzAnonOwnSteps ownSteps) {
        this.ownSteps = ownSteps;
    }
    public void setOwnLink(ConfirmPayerLink ownLink) {
        this.ownLink = ownLink;
    }
    public void setSubmitter(boolean submitter) {
        this.submitter = submitter;
    }
    public void setGroup(PqzAnonGroupDepositHidden group) {
        this.group = group;
    }
    public void setAttestation(PqzAnonCustodyAttestation attestation) {
        this.attestation = attestation;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof PqzAnonDepositHidden) {
            PqzAnonDepositHidden t = (PqzAnonDepositHidden) other;
            return (
              java.util.Objects.equals(seed, t.seed) && 
              
              java.util.Objects.equals(key, t.key) && 
              
              keyVersion == t.keyVersion && 
              
              java.util.Objects.equals(chain, t.chain) && 
              
              java.util.Objects.equals(token, t.token) && 
              
              java.util.Objects.equals(amount, t.amount) && 
              
              java.util.Objects.equals(payee, t.payee) && 
              
              java.util.Objects.equals(confirmed, t.confirmed) && 
              
              java.util.Objects.equals(batch, t.batch) && 
              
              validUntilBlock == t.validUntilBlock && 
              
              java.util.Objects.equals(envelope, t.envelope) && 
              
              java.util.Objects.equals(acceptTokenKeyExposure, t.acceptTokenKeyExposure) && 
              
              java.util.Objects.equals(payer, t.payer) && 
              
              java.util.Objects.equals(ownSteps, t.ownSteps) && 
              
              java.util.Objects.equals(ownLink, t.ownLink) && 
              
              submitter == t.submitter && 
              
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
        result = 31 * result + java.lang.Long.hashCode(keyVersion);
        result = 31 * result + java.util.Objects.hashCode(chain);
        result = 31 * result + java.util.Objects.hashCode(token);
        result = 31 * result + java.util.Objects.hashCode(amount);
        result = 31 * result + java.util.Objects.hashCode(payee);
        result = 31 * result + java.util.Objects.hashCode(confirmed);
        result = 31 * result + java.util.Objects.hashCode(batch);
        result = 31 * result + java.lang.Long.hashCode(validUntilBlock);
        result = 31 * result + java.util.Objects.hashCode(envelope);
        result = 31 * result + java.util.Objects.hashCode(acceptTokenKeyExposure);
        result = 31 * result + java.util.Objects.hashCode(payer);
        result = 31 * result + java.util.Objects.hashCode(ownSteps);
        result = 31 * result + java.util.Objects.hashCode(ownLink);
        result = 31 * result + java.lang.Boolean.hashCode(submitter);
        result = 31 * result + java.util.Objects.hashCode(group);
        result = 31 * result + java.util.Objects.hashCode(attestation);
        return result;
    }

    
    
    

}


