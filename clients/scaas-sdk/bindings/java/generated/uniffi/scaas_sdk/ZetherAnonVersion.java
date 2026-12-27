package uniffi.scaas_sdk;

/**
 * A listed payment KEM version and what it is for this wallet.
 */
public class ZetherAnonVersion {
    private long version;
    private ZetherAnonVersionUse used;

    public ZetherAnonVersion(
        long version, 
        ZetherAnonVersionUse used
    ) {
        
        this.version = version;
        
        this.used = used;
    }
    
    public long version() {
        return this.version;
    }
    
    public ZetherAnonVersionUse used() {
        return this.used;
    }
    public void setVersion(long version) {
        this.version = version;
    }
    public void setUsed(ZetherAnonVersionUse used) {
        this.used = used;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof ZetherAnonVersion) {
            ZetherAnonVersion t = (ZetherAnonVersion) other;
            return (
              version == t.version && 
              
              java.util.Objects.equals(used, t.used)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.lang.Long.hashCode(version);
        result = 31 * result + java.util.Objects.hashCode(used);
        return result;
    }

    
    
    

}


