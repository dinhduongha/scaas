package uniffi.scaas_sdk;

/**
 * The token's pause (`regulatedConfig()`), with the latest act on it.
 */
public class PauseRecord {
    private long pausedUntil;
    private long cooldownUntil;
    /**
     * the reference of the latest act; `None`: never paused
     */
    private java.lang.String refId;
    private AdminAct act;

    public PauseRecord(
        long pausedUntil, 
        long cooldownUntil, 
        java.lang.String refId, 
        AdminAct act
    ) {
        
        this.pausedUntil = pausedUntil;
        
        this.cooldownUntil = cooldownUntil;
        
        this.refId = refId;
        
        this.act = act;
    }
    
    public long pausedUntil() {
        return this.pausedUntil;
    }
    
    public long cooldownUntil() {
        return this.cooldownUntil;
    }
    
    public java.lang.String refId() {
        return this.refId;
    }
    
    public AdminAct act() {
        return this.act;
    }
    public void setPausedUntil(long pausedUntil) {
        this.pausedUntil = pausedUntil;
    }
    public void setCooldownUntil(long cooldownUntil) {
        this.cooldownUntil = cooldownUntil;
    }
    public void setRefId(java.lang.String refId) {
        this.refId = refId;
    }
    public void setAct(AdminAct act) {
        this.act = act;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof PauseRecord) {
            PauseRecord t = (PauseRecord) other;
            return (
              pausedUntil == t.pausedUntil && 
              
              cooldownUntil == t.cooldownUntil && 
              
              java.util.Objects.equals(refId, t.refId) && 
              
              java.util.Objects.equals(act, t.act)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.lang.Long.hashCode(pausedUntil);
        result = 31 * result + java.lang.Long.hashCode(cooldownUntil);
        result = 31 * result + java.util.Objects.hashCode(refId);
        result = 31 * result + java.util.Objects.hashCode(act);
        return result;
    }

    
    
    

}


