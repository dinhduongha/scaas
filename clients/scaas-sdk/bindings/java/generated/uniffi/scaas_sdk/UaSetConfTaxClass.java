package uniffi.scaas_sdk;

/**
 * A request on the chain profile's `GovernanceRouter` (spec §11) for the row named below.
 * UASetConfTaxClass
 */
public class UaSetConfTaxClass {
    private KeyRef signer;
    private java.lang.String chain;
    /**
     * the lane, decimal
     */
    private java.lang.String batch;
    private java.lang.String target;
    private java.lang.String taxClass;
    private java.lang.String taxMode;
    private java.lang.String rateMinPpm;
    private java.lang.String rateMaxPpm;
    private boolean capped;
    private java.lang.String floor;
    /**
     * the target's chain word (CTR-GOV-0028) where the struct signs one; `None`: the chain profile's `chain_uid`
     */
    private java.lang.String chainUid;
    private Envelope envelope;

    public UaSetConfTaxClass(
        KeyRef signer, 
        java.lang.String chain, 
        java.lang.String batch, 
        java.lang.String target, 
        java.lang.String taxClass, 
        java.lang.String taxMode, 
        java.lang.String rateMinPpm, 
        java.lang.String rateMaxPpm, 
        boolean capped, 
        java.lang.String floor, 
        java.lang.String chainUid, 
        Envelope envelope
    ) {
        
        this.signer = signer;
        
        this.chain = chain;
        
        this.batch = batch;
        
        this.target = target;
        
        this.taxClass = taxClass;
        
        this.taxMode = taxMode;
        
        this.rateMinPpm = rateMinPpm;
        
        this.rateMaxPpm = rateMaxPpm;
        
        this.capped = capped;
        
        this.floor = floor;
        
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
    
    public java.lang.String taxClass() {
        return this.taxClass;
    }
    
    public java.lang.String taxMode() {
        return this.taxMode;
    }
    
    public java.lang.String rateMinPpm() {
        return this.rateMinPpm;
    }
    
    public java.lang.String rateMaxPpm() {
        return this.rateMaxPpm;
    }
    
    public boolean capped() {
        return this.capped;
    }
    
    public java.lang.String floor() {
        return this.floor;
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
    public void setTaxClass(java.lang.String taxClass) {
        this.taxClass = taxClass;
    }
    public void setTaxMode(java.lang.String taxMode) {
        this.taxMode = taxMode;
    }
    public void setRateMinPpm(java.lang.String rateMinPpm) {
        this.rateMinPpm = rateMinPpm;
    }
    public void setRateMaxPpm(java.lang.String rateMaxPpm) {
        this.rateMaxPpm = rateMaxPpm;
    }
    public void setCapped(boolean capped) {
        this.capped = capped;
    }
    public void setFloor(java.lang.String floor) {
        this.floor = floor;
    }
    public void setChainUid(java.lang.String chainUid) {
        this.chainUid = chainUid;
    }
    public void setEnvelope(Envelope envelope) {
        this.envelope = envelope;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof UaSetConfTaxClass) {
            UaSetConfTaxClass t = (UaSetConfTaxClass) other;
            return (
              java.util.Objects.equals(signer, t.signer) && 
              
              java.util.Objects.equals(chain, t.chain) && 
              
              java.util.Objects.equals(batch, t.batch) && 
              
              java.util.Objects.equals(target, t.target) && 
              
              java.util.Objects.equals(taxClass, t.taxClass) && 
              
              java.util.Objects.equals(taxMode, t.taxMode) && 
              
              java.util.Objects.equals(rateMinPpm, t.rateMinPpm) && 
              
              java.util.Objects.equals(rateMaxPpm, t.rateMaxPpm) && 
              
              capped == t.capped && 
              
              java.util.Objects.equals(floor, t.floor) && 
              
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
        result = 31 * result + java.util.Objects.hashCode(taxClass);
        result = 31 * result + java.util.Objects.hashCode(taxMode);
        result = 31 * result + java.util.Objects.hashCode(rateMinPpm);
        result = 31 * result + java.util.Objects.hashCode(rateMaxPpm);
        result = 31 * result + java.lang.Boolean.hashCode(capped);
        result = 31 * result + java.util.Objects.hashCode(floor);
        result = 31 * result + java.util.Objects.hashCode(chainUid);
        result = 31 * result + java.util.Objects.hashCode(envelope);
        return result;
    }

    
    
    

}


