package uniffi.scaas_sdk;

/**
 * `UAPqzTransfer` / `UAPqzTransferCompact`: the real `legs` and `decoys` legs of amount 0 the SDK draws from the registry
 * line's `0x0142` lists, every leg's position shuffled (CTR-UA-0029; their count one the set builds, 1, 2, 4 or 8),
 * `decoy_fee` the per-leg fee (decimal; at least the token's `minDecoyFee`, the contract's check).
 */
public class PqzTransferMulti {
    private KeyRef signer;
    private java.lang.String chain;
    private java.lang.String token;
    private java.lang.String batch;
    private long keyVersion;
    private java.util.List<PqzLeg> legs;
    private int decoys;
    private java.lang.String decoyFee;
    private long validUntilBlock;
    private Envelope envelope;
    /**
     * the refused payment this one builds again, by its operation id: built on its nonce. Once that is spent: `PaymentLanded` where
     * one of its attempts landed, `PaymentNonceSpent` where another operation took it
     */
    private java.lang.String rebuilds;
    /**
     * the holder's word on the exposure of its key of `token`, on a token of its own key without the opening alone: what it holds there
     * is decrypted under that key. Shown to the holder before; none: not given
     */
    private AcceptPqzTokenKeyExposure acceptTokenKeyExposure;
    /**
     * a second auditor for this payment, named by the payer alone ([`super::Confidential::pqz_transfer_second_auditor_review`] first):
     * 1, 2, 4 or 8 payees, the decoys among them; `decoy_fee` is 0 for one
     */
    private PqzSecondAuditor secondAuditor;

    public PqzTransferMulti(
        KeyRef signer, 
        java.lang.String chain, 
        java.lang.String token, 
        java.lang.String batch, 
        long keyVersion, 
        java.util.List<PqzLeg> legs, 
        int decoys, 
        java.lang.String decoyFee, 
        long validUntilBlock, 
        Envelope envelope, 
        java.lang.String rebuilds, 
        AcceptPqzTokenKeyExposure acceptTokenKeyExposure, 
        PqzSecondAuditor secondAuditor
    ) {
        
        this.signer = signer;
        
        this.chain = chain;
        
        this.token = token;
        
        this.batch = batch;
        
        this.keyVersion = keyVersion;
        
        this.legs = legs;
        
        this.decoys = decoys;
        
        this.decoyFee = decoyFee;
        
        this.validUntilBlock = validUntilBlock;
        
        this.envelope = envelope;
        
        this.rebuilds = rebuilds;
        
        this.acceptTokenKeyExposure = acceptTokenKeyExposure;
        
        this.secondAuditor = secondAuditor;
    }
    
    public KeyRef signer() {
        return this.signer;
    }
    
    public java.lang.String chain() {
        return this.chain;
    }
    
    public java.lang.String token() {
        return this.token;
    }
    
    public java.lang.String batch() {
        return this.batch;
    }
    
    public long keyVersion() {
        return this.keyVersion;
    }
    
    public java.util.List<PqzLeg> legs() {
        return this.legs;
    }
    
    public int decoys() {
        return this.decoys;
    }
    
    public java.lang.String decoyFee() {
        return this.decoyFee;
    }
    
    public long validUntilBlock() {
        return this.validUntilBlock;
    }
    
    public Envelope envelope() {
        return this.envelope;
    }
    
    public java.lang.String rebuilds() {
        return this.rebuilds;
    }
    
    public AcceptPqzTokenKeyExposure acceptTokenKeyExposure() {
        return this.acceptTokenKeyExposure;
    }
    
    public PqzSecondAuditor secondAuditor() {
        return this.secondAuditor;
    }
    public void setSigner(KeyRef signer) {
        this.signer = signer;
    }
    public void setChain(java.lang.String chain) {
        this.chain = chain;
    }
    public void setToken(java.lang.String token) {
        this.token = token;
    }
    public void setBatch(java.lang.String batch) {
        this.batch = batch;
    }
    public void setKeyVersion(long keyVersion) {
        this.keyVersion = keyVersion;
    }
    public void setLegs(java.util.List<PqzLeg> legs) {
        this.legs = legs;
    }
    public void setDecoys(int decoys) {
        this.decoys = decoys;
    }
    public void setDecoyFee(java.lang.String decoyFee) {
        this.decoyFee = decoyFee;
    }
    public void setValidUntilBlock(long validUntilBlock) {
        this.validUntilBlock = validUntilBlock;
    }
    public void setEnvelope(Envelope envelope) {
        this.envelope = envelope;
    }
    public void setRebuilds(java.lang.String rebuilds) {
        this.rebuilds = rebuilds;
    }
    public void setAcceptTokenKeyExposure(AcceptPqzTokenKeyExposure acceptTokenKeyExposure) {
        this.acceptTokenKeyExposure = acceptTokenKeyExposure;
    }
    public void setSecondAuditor(PqzSecondAuditor secondAuditor) {
        this.secondAuditor = secondAuditor;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof PqzTransferMulti) {
            PqzTransferMulti t = (PqzTransferMulti) other;
            return (
              java.util.Objects.equals(signer, t.signer) && 
              
              java.util.Objects.equals(chain, t.chain) && 
              
              java.util.Objects.equals(token, t.token) && 
              
              java.util.Objects.equals(batch, t.batch) && 
              
              keyVersion == t.keyVersion && 
              
              java.util.Objects.equals(legs, t.legs) && 
              
              decoys == t.decoys && 
              
              java.util.Objects.equals(decoyFee, t.decoyFee) && 
              
              validUntilBlock == t.validUntilBlock && 
              
              java.util.Objects.equals(envelope, t.envelope) && 
              
              java.util.Objects.equals(rebuilds, t.rebuilds) && 
              
              java.util.Objects.equals(acceptTokenKeyExposure, t.acceptTokenKeyExposure) && 
              
              java.util.Objects.equals(secondAuditor, t.secondAuditor)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(signer);
        result = 31 * result + java.util.Objects.hashCode(chain);
        result = 31 * result + java.util.Objects.hashCode(token);
        result = 31 * result + java.util.Objects.hashCode(batch);
        result = 31 * result + java.lang.Long.hashCode(keyVersion);
        result = 31 * result + java.util.Objects.hashCode(legs);
        result = 31 * result + java.lang.Integer.hashCode(decoys);
        result = 31 * result + java.util.Objects.hashCode(decoyFee);
        result = 31 * result + java.lang.Long.hashCode(validUntilBlock);
        result = 31 * result + java.util.Objects.hashCode(envelope);
        result = 31 * result + java.util.Objects.hashCode(rebuilds);
        result = 31 * result + java.util.Objects.hashCode(acceptTokenKeyExposure);
        result = 31 * result + java.util.Objects.hashCode(secondAuditor);
        return result;
    }

    
    
    

}


