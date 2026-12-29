package uniffi.scaas_sdk;

/**
 * A request on the chain profile's `GovernanceRouter` (spec §11) for the row named below.
 * UASetAuditorKey
 */
public class UaSetAuditorKey {
    private KeyRef signer;
    private java.lang.String chain;
    /**
     * the lane, decimal
     */
    private java.lang.String batch;
    private java.lang.String target;
    private java.lang.String newKey;
    private java.lang.String epoch;
    private java.lang.String pop;
    /**
     * the target's chain word (CTR-GOV-0028) where the struct signs one; `None`: the chain profile's `chain_uid`
     */
    private java.lang.String chainUid;
    private Envelope envelope;

    public UaSetAuditorKey(
        KeyRef signer, 
        java.lang.String chain, 
        java.lang.String batch, 
        java.lang.String target, 
        java.lang.String newKey, 
        java.lang.String epoch, 
        java.lang.String pop, 
        java.lang.String chainUid, 
        Envelope envelope
    ) {
        
        this.signer = signer;
        
        this.chain = chain;
        
        this.batch = batch;
        
        this.target = target;
        
        this.newKey = newKey;
        
        this.epoch = epoch;
        
        this.pop = pop;
        
        this.chainUid = chainUid;
        
        this.envelope = envelope;
    }
    
    public KeyRef signer() {
        return this.signer;
    }
    
    public java.lang.String chain() {
        return this.chain;
    }
    
    public java.lang.String batch() {
        return this.batch;
    }
    
    public java.lang.String target() {
        return this.target;
    }
    
    public java.lang.String newKey() {
        return this.newKey;
    }
    
    public java.lang.String epoch() {
        return this.epoch;
    }
    
    public java.lang.String pop() {
        return this.pop;
    }
    
    public java.lang.String chainUid() {
        return this.chainUid;
    }
    
    public Envelope envelope() {
        return this.envelope;
    }
    public void setSigner(KeyRef signer) {
        this.signer = signer;
    }
    public void setChain(java.lang.String chain) {
        this.chain = chain;
    }
    public void setBatch(java.lang.String batch) {
        this.batch = batch;
    }
    public void setTarget(java.lang.String target) {
        this.target = target;
    }
    public void setNewKey(java.lang.String newKey) {
        this.newKey = newKey;
    }
    public void setEpoch(java.lang.String epoch) {
        this.epoch = epoch;
    }
    public void setPop(java.lang.String pop) {
        this.pop = pop;
    }
    public void setChainUid(java.lang.String chainUid) {
        this.chainUid = chainUid;
    }
    public void setEnvelope(Envelope envelope) {
        this.envelope = envelope;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof UaSetAuditorKey) {
            UaSetAuditorKey t = (UaSetAuditorKey) other;
            return (
              java.util.Objects.equals(signer, t.signer) && 
              
              java.util.Objects.equals(chain, t.chain) && 
              
              java.util.Objects.equals(batch, t.batch) && 
              
              java.util.Objects.equals(target, t.target) && 
              
              java.util.Objects.equals(newKey, t.newKey) && 
              
              java.util.Objects.equals(epoch, t.epoch) && 
              
              java.util.Objects.equals(pop, t.pop) && 
              
              java.util.Objects.equals(chainUid, t.chainUid) && 
              
              java.util.Objects.equals(envelope, t.envelope)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(signer);
        result = 31 * result + java.util.Objects.hashCode(chain);
        result = 31 * result + java.util.Objects.hashCode(batch);
        result = 31 * result + java.util.Objects.hashCode(target);
        result = 31 * result + java.util.Objects.hashCode(newKey);
        result = 31 * result + java.util.Objects.hashCode(epoch);
        result = 31 * result + java.util.Objects.hashCode(pop);
        result = 31 * result + java.util.Objects.hashCode(chainUid);
        result = 31 * result + java.util.Objects.hashCode(envelope);
        return result;
    }

    
    
    

}


