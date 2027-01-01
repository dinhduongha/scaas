package uniffi.scaas_sdk;

/**
 * A scoped key's registration as the chain has it.
 */
public class PqzScopedKeyRegistration {
    /**
     * what [`Account::pqz_scoped_key_registration`] takes, after a restart too
     */
    private java.lang.String id;
    private ScopedKeyStage stage;
    /**
     * the write to post now
     */
    private RegistryJob job;

    public PqzScopedKeyRegistration(
        java.lang.String id, 
        ScopedKeyStage stage, 
        RegistryJob job
    ) {
        
        this.id = id;
        
        this.stage = stage;
        
        this.job = job;
    }
    
    public java.lang.String id() {
        return this.id;
    }
    
    public ScopedKeyStage stage() {
        return this.stage;
    }
    
    public RegistryJob job() {
        return this.job;
    }
    public void setId(java.lang.String id) {
        this.id = id;
    }
    public void setStage(ScopedKeyStage stage) {
        this.stage = stage;
    }
    public void setJob(RegistryJob job) {
        this.job = job;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof PqzScopedKeyRegistration) {
            PqzScopedKeyRegistration t = (PqzScopedKeyRegistration) other;
            return (
              java.util.Objects.equals(id, t.id) && 
              
              java.util.Objects.equals(stage, t.stage) && 
              
              java.util.Objects.equals(job, t.job)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(id);
        result = 31 * result + java.util.Objects.hashCode(stage);
        result = 31 * result + java.util.Objects.hashCode(job);
        return result;
    }

    
    
    

}


