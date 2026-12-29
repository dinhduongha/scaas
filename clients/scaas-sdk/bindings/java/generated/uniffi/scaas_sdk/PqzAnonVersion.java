package uniffi.scaas_sdk;

/**
 * A registered version and its use.
 */
public class PqzAnonVersion {
    private long version;
    private PqzAnonVersionUse used;
    /**
     * its registered key is not this key's: another seed of the same UA (an `msig`'s) made it, and no delivery sent under it opens here
     */
    private boolean outside;

    public PqzAnonVersion(
        long version, 
        PqzAnonVersionUse used, 
        boolean outside
    ) {
        
        this.version = version;
        
        this.used = used;
        
        this.outside = outside;
    }
    
    public long version() {
        return this.version;
    }
    
    public PqzAnonVersionUse used() {
        return this.used;
    }
    
    public boolean outside() {
        return this.outside;
    }
    public void setVersion(long version) {
        this.version = version;
    }
    public void setUsed(PqzAnonVersionUse used) {
        this.used = used;
    }
    public void setOutside(boolean outside) {
        this.outside = outside;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof PqzAnonVersion) {
            PqzAnonVersion t = (PqzAnonVersion) other;
            return (
              version == t.version && 
              
              java.util.Objects.equals(used, t.used) && 
              
              outside == t.outside
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.lang.Long.hashCode(version);
        result = 31 * result + java.util.Objects.hashCode(used);
        result = 31 * result + java.lang.Boolean.hashCode(outside);
        return result;
    }

    
    
    

}


