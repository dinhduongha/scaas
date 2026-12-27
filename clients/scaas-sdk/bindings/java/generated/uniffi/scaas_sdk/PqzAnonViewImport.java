package uniffi.scaas_sdk;

/**
 * What the user is shown of an import.
 */
public class PqzAnonViewImport {
    /**
     * the value to compare with the exporting device's
     */
    private java.lang.String check;
    /**
     * these bytes were compared here before
     */
    private boolean confirmed;
    /**
     * a shared or a full key: every version registered on the chain
     */
    private java.util.List<PqzAnonVersion> versions;
    /**
     * one of them is [`PqzAnonVersionUse::Unconfirmed`]: the handle issues nothing on this chain until a new export
     */
    private boolean issuesNothingHere;
    /**
     * one version's key: what it issues for; empty: it watches only
     */
    private java.util.List<AnonDedication> pools;

    public PqzAnonViewImport(
        java.lang.String check, 
        boolean confirmed, 
        java.util.List<PqzAnonVersion> versions, 
        boolean issuesNothingHere, 
        java.util.List<AnonDedication> pools
    ) {
        
        this.check = check;
        
        this.confirmed = confirmed;
        
        this.versions = versions;
        
        this.issuesNothingHere = issuesNothingHere;
        
        this.pools = pools;
    }
    
    public java.lang.String check() {
        return this.check;
    }
    
    public boolean confirmed() {
        return this.confirmed;
    }
    
    public java.util.List<PqzAnonVersion> versions() {
        return this.versions;
    }
    
    public boolean issuesNothingHere() {
        return this.issuesNothingHere;
    }
    
    public java.util.List<AnonDedication> pools() {
        return this.pools;
    }
    public void setCheck(java.lang.String check) {
        this.check = check;
    }
    public void setConfirmed(boolean confirmed) {
        this.confirmed = confirmed;
    }
    public void setVersions(java.util.List<PqzAnonVersion> versions) {
        this.versions = versions;
    }
    public void setIssuesNothingHere(boolean issuesNothingHere) {
        this.issuesNothingHere = issuesNothingHere;
    }
    public void setPools(java.util.List<AnonDedication> pools) {
        this.pools = pools;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof PqzAnonViewImport) {
            PqzAnonViewImport t = (PqzAnonViewImport) other;
            return (
              java.util.Objects.equals(check, t.check) && 
              
              confirmed == t.confirmed && 
              
              java.util.Objects.equals(versions, t.versions) && 
              
              issuesNothingHere == t.issuesNothingHere && 
              
              java.util.Objects.equals(pools, t.pools)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(check);
        result = 31 * result + java.lang.Boolean.hashCode(confirmed);
        result = 31 * result + java.util.Objects.hashCode(versions);
        result = 31 * result + java.lang.Boolean.hashCode(issuesNothingHere);
        result = 31 * result + java.util.Objects.hashCode(pools);
        return result;
    }

    
    
    

}


