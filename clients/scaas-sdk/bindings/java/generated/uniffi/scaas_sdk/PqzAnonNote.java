package uniffi.scaas_sdk;

/**
 * One line of the pool: its root, its live note (if any) and its state.
 */
public class PqzAnonNote {
    private PqzAnonNoteId id;
    /**
     * the label's deposit and its depositor, `0x` + 64 hex: who can revoke a received `CREATOR` note until it has left the pool
     */
    private long depositNo;
    private java.lang.String depositor;
    /**
     * the live note's leaf index
     */
    private java.lang.Integer position;
    /**
     * the root's value and the live note's
     */
    private PqzAnonAmount value;
    private PqzAnonAmount liveValue;
    private PqzAnonNoteState state;
    private PqzAnonApart apart;
    private PqzAnonExit exit;
    /**
     * the payment KEM version and the address number a received note was paid to
     */
    private java.lang.Long kemVersion;
    private java.lang.Integer k;
    private java.util.List<PqzAnonSpend> spends;

    public PqzAnonNote(
        PqzAnonNoteId id, 
        long depositNo, 
        java.lang.String depositor, 
        java.lang.Integer position, 
        PqzAnonAmount value, 
        PqzAnonAmount liveValue, 
        PqzAnonNoteState state, 
        PqzAnonApart apart, 
        PqzAnonExit exit, 
        java.lang.Long kemVersion, 
        java.lang.Integer k, 
        java.util.List<PqzAnonSpend> spends
    ) {
        
        this.id = id;
        
        this.depositNo = depositNo;
        
        this.depositor = depositor;
        
        this.position = position;
        
        this.value = value;
        
        this.liveValue = liveValue;
        
        this.state = state;
        
        this.apart = apart;
        
        this.exit = exit;
        
        this.kemVersion = kemVersion;
        
        this.k = k;
        
        this.spends = spends;
    }
    
    public PqzAnonNoteId id() {
        return this.id;
    }
    
    public long depositNo() {
        return this.depositNo;
    }
    
    public java.lang.String depositor() {
        return this.depositor;
    }
    
    public java.lang.Integer position() {
        return this.position;
    }
    
    public PqzAnonAmount value() {
        return this.value;
    }
    
    public PqzAnonAmount liveValue() {
        return this.liveValue;
    }
    
    public PqzAnonNoteState state() {
        return this.state;
    }
    
    public PqzAnonApart apart() {
        return this.apart;
    }
    
    public PqzAnonExit exit() {
        return this.exit;
    }
    
    public java.lang.Long kemVersion() {
        return this.kemVersion;
    }
    
    public java.lang.Integer k() {
        return this.k;
    }
    
    public java.util.List<PqzAnonSpend> spends() {
        return this.spends;
    }
    public void setId(PqzAnonNoteId id) {
        this.id = id;
    }
    public void setDepositNo(long depositNo) {
        this.depositNo = depositNo;
    }
    public void setDepositor(java.lang.String depositor) {
        this.depositor = depositor;
    }
    public void setPosition(java.lang.Integer position) {
        this.position = position;
    }
    public void setValue(PqzAnonAmount value) {
        this.value = value;
    }
    public void setLiveValue(PqzAnonAmount liveValue) {
        this.liveValue = liveValue;
    }
    public void setState(PqzAnonNoteState state) {
        this.state = state;
    }
    public void setApart(PqzAnonApart apart) {
        this.apart = apart;
    }
    public void setExit(PqzAnonExit exit) {
        this.exit = exit;
    }
    public void setKemVersion(java.lang.Long kemVersion) {
        this.kemVersion = kemVersion;
    }
    public void setK(java.lang.Integer k) {
        this.k = k;
    }
    public void setSpends(java.util.List<PqzAnonSpend> spends) {
        this.spends = spends;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof PqzAnonNote) {
            PqzAnonNote t = (PqzAnonNote) other;
            return (
              java.util.Objects.equals(id, t.id) && 
              
              depositNo == t.depositNo && 
              
              java.util.Objects.equals(depositor, t.depositor) && 
              
              java.util.Objects.equals(position, t.position) && 
              
              java.util.Objects.equals(value, t.value) && 
              
              java.util.Objects.equals(liveValue, t.liveValue) && 
              
              java.util.Objects.equals(state, t.state) && 
              
              java.util.Objects.equals(apart, t.apart) && 
              
              java.util.Objects.equals(exit, t.exit) && 
              
              java.util.Objects.equals(kemVersion, t.kemVersion) && 
              
              java.util.Objects.equals(k, t.k) && 
              
              java.util.Objects.equals(spends, t.spends)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(id);
        result = 31 * result + java.lang.Long.hashCode(depositNo);
        result = 31 * result + java.util.Objects.hashCode(depositor);
        result = 31 * result + java.util.Objects.hashCode(position);
        result = 31 * result + java.util.Objects.hashCode(value);
        result = 31 * result + java.util.Objects.hashCode(liveValue);
        result = 31 * result + java.util.Objects.hashCode(state);
        result = 31 * result + java.util.Objects.hashCode(apart);
        result = 31 * result + java.util.Objects.hashCode(exit);
        result = 31 * result + java.util.Objects.hashCode(kemVersion);
        result = 31 * result + java.util.Objects.hashCode(k);
        result = 31 * result + java.util.Objects.hashCode(spends);
        return result;
    }

    
    
    

}


