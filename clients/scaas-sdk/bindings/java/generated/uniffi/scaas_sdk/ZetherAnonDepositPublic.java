package uniffi.scaas_sdk;

/**
 * `zether_anon_deposit_public`: a public denomination of the depositor's own balance into the pool.
 */
public class ZetherAnonDepositPublic {
    /**
     * the open set whose pool keys the note is of
     */
    private java.lang.String seed;
    /**
     * the depositor's key: a UA's or a native EVM one, or a group's (`KeyRef::Msig`, `KeyRef::BlsMulti`)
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
    private long validUntilBlock;
    /**
     * writes a dummy delivery record, so a deposit for oneself looks like a payment
     */
    private boolean dummy;
    /**
     * of a group's deposit: what its builder's wallet made of these same fields
     */
    private ZetherAnonGroupDeposit group;
    /**
     * of an `msig`'s deposit: the building member's attestation of it (role 1)
     */
    private ZetherAnonCustodyAttestation attestation;
    /**
     * always absent: no form of this call has a second auditor, and one that is asked for is `SecondAuditorFormUnsupported`, before
     * anything is read (SAU-0070)
     */
    private java.lang.String secondAuditor;

    public ZetherAnonDepositPublic(
        java.lang.String seed, 
        KeyRef key, 
        java.lang.String chain, 
        java.lang.String token, 
        java.lang.String denomination, 
        AnonPayee payee, 
        AnonPayeeTerms confirmed, 
        long validUntilBlock, 
        boolean dummy, 
        ZetherAnonGroupDeposit group, 
        ZetherAnonCustodyAttestation attestation, 
        java.lang.String secondAuditor
    ) {
        
        this.seed = seed;
        
        this.key = key;
        
        this.chain = chain;
        
        this.token = token;
        
        this.denomination = denomination;
        
        this.payee = payee;
        
        this.confirmed = confirmed;
        
        this.validUntilBlock = validUntilBlock;
        
        this.dummy = dummy;
        
        this.group = group;
        
        this.attestation = attestation;
        
        this.secondAuditor = secondAuditor;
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
    
    public long validUntilBlock() {
        return this.validUntilBlock;
    }
    
    public boolean dummy() {
        return this.dummy;
    }
    
    public ZetherAnonGroupDeposit group() {
        return this.group;
    }
    
    public ZetherAnonCustodyAttestation attestation() {
        return this.attestation;
    }
    
    public java.lang.String secondAuditor() {
        return this.secondAuditor;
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
    public void setValidUntilBlock(long validUntilBlock) {
        this.validUntilBlock = validUntilBlock;
    }
    public void setDummy(boolean dummy) {
        this.dummy = dummy;
    }
    public void setGroup(ZetherAnonGroupDeposit group) {
        this.group = group;
    }
    public void setAttestation(ZetherAnonCustodyAttestation attestation) {
        this.attestation = attestation;
    }
    public void setSecondAuditor(java.lang.String secondAuditor) {
        this.secondAuditor = secondAuditor;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof ZetherAnonDepositPublic) {
            ZetherAnonDepositPublic t = (ZetherAnonDepositPublic) other;
            return (
              java.util.Objects.equals(seed, t.seed) && 
              
              java.util.Objects.equals(key, t.key) && 
              
              java.util.Objects.equals(chain, t.chain) && 
              
              java.util.Objects.equals(token, t.token) && 
              
              java.util.Objects.equals(denomination, t.denomination) && 
              
              java.util.Objects.equals(payee, t.payee) && 
              
              java.util.Objects.equals(confirmed, t.confirmed) && 
              
              validUntilBlock == t.validUntilBlock && 
              
              dummy == t.dummy && 
              
              java.util.Objects.equals(group, t.group) && 
              
              java.util.Objects.equals(attestation, t.attestation) && 
              
              java.util.Objects.equals(secondAuditor, t.secondAuditor)
              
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
        result = 31 * result + java.lang.Long.hashCode(validUntilBlock);
        result = 31 * result + java.lang.Boolean.hashCode(dummy);
        result = 31 * result + java.util.Objects.hashCode(group);
        result = 31 * result + java.util.Objects.hashCode(attestation);
        result = 31 * result + java.util.Objects.hashCode(secondAuditor);
        return result;
    }

    
    
    

}


