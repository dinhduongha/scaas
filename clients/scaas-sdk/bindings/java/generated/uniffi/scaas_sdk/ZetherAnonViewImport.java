package uniffi.scaas_sdk;

/**
 * What the user is shown of an import.
 */
public class ZetherAnonViewImport {
    /**
     * the value to compare with the exporting device's
     */
    private java.lang.String check;
    private boolean issues;
    /**
     * a shared or a full key's versions; with one `Unconfirmed` the handle issues nothing until a new export
     */
    private java.util.List<ZetherAnonVersion> versions;
    /**
     * those of them whose registered key is not of this key's root: another seed of the same UA (an `msig`'s) made it, and no
     * envelope sent under it opens here
     */
    private long[] outside;
    /**
     * the key is the pool key of the set it is imported beside
     */
    private boolean ownSeed;

    public ZetherAnonViewImport(
        java.lang.String check, 
        boolean issues, 
        java.util.List<ZetherAnonVersion> versions, 
        long[] outside, 
        boolean ownSeed
    ) {
        
        this.check = check;
        
        this.issues = issues;
        
        this.versions = versions;
        
        this.outside = outside;
        
        this.ownSeed = ownSeed;
    }
    
    public java.lang.String check() {
        return this.check;
    }
    
    public boolean issues() {
        return this.issues;
    }
    
    public java.util.List<ZetherAnonVersion> versions() {
        return this.versions;
    }
    
    public long[] outside() {
        return this.outside;
    }
    
    public boolean ownSeed() {
        return this.ownSeed;
    }
    public void setCheck(java.lang.String check) {
        this.check = check;
    }
    public void setIssues(boolean issues) {
        this.issues = issues;
    }
    public void setVersions(java.util.List<ZetherAnonVersion> versions) {
        this.versions = versions;
    }
    public void setOutside(long[] outside) {
        this.outside = outside;
    }
    public void setOwnSeed(boolean ownSeed) {
        this.ownSeed = ownSeed;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof ZetherAnonViewImport) {
            ZetherAnonViewImport t = (ZetherAnonViewImport) other;
            return (
              java.util.Objects.equals(check, t.check) && 
              
              issues == t.issues && 
              
              java.util.Objects.equals(versions, t.versions) && 
              
              java.util.Objects.equals(outside, t.outside) && 
              
              ownSeed == t.ownSeed
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(check);
        result = 31 * result + java.lang.Boolean.hashCode(issues);
        result = 31 * result + java.util.Objects.hashCode(versions);
        result = 31 * result + java.util.Objects.hashCode(outside);
        result = 31 * result + java.lang.Boolean.hashCode(ownSeed);
        return result;
    }

    
    
    

}


