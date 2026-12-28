package uniffi.scaas_sdk;

/**
 * An account's freeze record (`freezeOf(account)`), with the latest act on it. One that ran out keeps its reference.
 */
public class FreezeRecord {
    private long until;
    private long episodeStart;
    private long issuerCooldownUntil;
    private boolean recordBacked;
    /**
     * the order behind a record-backed freeze
     */
    private java.lang.String recordId;
    /**
     * the reference of the latest act; `None`: no act on this account
     */
    private java.lang.String refId;
    private AdminAct act;

    public FreezeRecord(
        long until, 
        long episodeStart, 
        long issuerCooldownUntil, 
        boolean recordBacked, 
        java.lang.String recordId, 
        java.lang.String refId, 
        AdminAct act
    ) {
        
        this.until = until;
        
        this.episodeStart = episodeStart;
        
        this.issuerCooldownUntil = issuerCooldownUntil;
        
        this.recordBacked = recordBacked;
        
        this.recordId = recordId;
        
        this.refId = refId;
        
        this.act = act;
    }
    
    public long until() {
        return this.until;
    }
    
    public long episodeStart() {
        return this.episodeStart;
    }
    
    public long issuerCooldownUntil() {
        return this.issuerCooldownUntil;
    }
    
    public boolean recordBacked() {
        return this.recordBacked;
    }
    
    public java.lang.String recordId() {
        return this.recordId;
    }
    
    public java.lang.String refId() {
        return this.refId;
    }
    
    public AdminAct act() {
        return this.act;
    }
    public void setUntil(long until) {
        this.until = until;
    }
    public void setEpisodeStart(long episodeStart) {
        this.episodeStart = episodeStart;
    }
    public void setIssuerCooldownUntil(long issuerCooldownUntil) {
        this.issuerCooldownUntil = issuerCooldownUntil;
    }
    public void setRecordBacked(boolean recordBacked) {
        this.recordBacked = recordBacked;
    }
    public void setRecordId(java.lang.String recordId) {
        this.recordId = recordId;
    }
    public void setRefId(java.lang.String refId) {
        this.refId = refId;
    }
    public void setAct(AdminAct act) {
        this.act = act;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof FreezeRecord) {
            FreezeRecord t = (FreezeRecord) other;
            return (
              until == t.until && 
              
              episodeStart == t.episodeStart && 
              
              issuerCooldownUntil == t.issuerCooldownUntil && 
              
              recordBacked == t.recordBacked && 
              
              java.util.Objects.equals(recordId, t.recordId) && 
              
              java.util.Objects.equals(refId, t.refId) && 
              
              java.util.Objects.equals(act, t.act)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.lang.Long.hashCode(until);
        result = 31 * result + java.lang.Long.hashCode(episodeStart);
        result = 31 * result + java.lang.Long.hashCode(issuerCooldownUntil);
        result = 31 * result + java.lang.Boolean.hashCode(recordBacked);
        result = 31 * result + java.util.Objects.hashCode(recordId);
        result = 31 * result + java.util.Objects.hashCode(refId);
        result = 31 * result + java.util.Objects.hashCode(act);
        return result;
    }

    
    
    

}


