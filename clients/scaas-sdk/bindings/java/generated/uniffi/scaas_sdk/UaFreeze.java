package uniffi.scaas_sdk;

/**
 * A request on the chain profile's `GovernanceRouter` (spec §11) for the row named below.
 * UAFreeze
 */
public class UaFreeze {
    private KeyRef signer;
    private java.lang.String chain;
    /**
     * the lane, decimal
     */
    private java.lang.String batch;
    private java.lang.String target;
    private java.lang.String account;
    private java.lang.String refId;
    private java.lang.String recordId;
    /**
     * the target's chain word (CTR-GOV-0028) where the struct signs one; `None`: the chain profile's `chain_uid`
     */
    private java.lang.String chainUid;
    private Envelope envelope;

    public UaFreeze(
        KeyRef signer, 
        java.lang.String chain, 
        java.lang.String batch, 
        java.lang.String target, 
        java.lang.String account, 
        java.lang.String refId, 
        java.lang.String recordId, 
        java.lang.String chainUid, 
        Envelope envelope
    ) {
        
        this.signer = signer;
        
        this.chain = chain;
        
        this.batch = batch;
        
        this.target = target;
        
        this.account = account;
        
        this.refId = refId;
        
        this.recordId = recordId;
        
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
    
    public java.lang.String account() {
        return this.account;
    }
    
    public java.lang.String refId() {
        return this.refId;
    }
    
    public java.lang.String recordId() {
        return this.recordId;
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
    public void setAccount(java.lang.String account) {
        this.account = account;
    }
    public void setRefId(java.lang.String refId) {
        this.refId = refId;
    }
    public void setRecordId(java.lang.String recordId) {
        this.recordId = recordId;
    }
    public void setChainUid(java.lang.String chainUid) {
        this.chainUid = chainUid;
    }
    public void setEnvelope(Envelope envelope) {
        this.envelope = envelope;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof UaFreeze) {
            UaFreeze t = (UaFreeze) other;
            return (
              java.util.Objects.equals(signer, t.signer) && 
              
              java.util.Objects.equals(chain, t.chain) && 
              
              java.util.Objects.equals(batch, t.batch) && 
              
              java.util.Objects.equals(target, t.target) && 
              
              java.util.Objects.equals(account, t.account) && 
              
              java.util.Objects.equals(refId, t.refId) && 
              
              java.util.Objects.equals(recordId, t.recordId) && 
              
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
        result = 31 * result + java.util.Objects.hashCode(account);
        result = 31 * result + java.util.Objects.hashCode(refId);
        result = 31 * result + java.util.Objects.hashCode(recordId);
        result = 31 * result + java.util.Objects.hashCode(chainUid);
        result = 31 * result + java.util.Objects.hashCode(envelope);
        return result;
    }

    
    
    

}


