package uniffi.scaas_sdk;

/**
 * The seeds a migrated "default" moves into the profile at `set_passphrase` (owner 2026-11-28, review G-3), from the keystore's
 * public fields: their count and labels, shown to the user before sealing.
 */
public class MigratedSeeds {
    private int seeds;
    private java.util.List<java.lang.String> labels;

    public MigratedSeeds(
        int seeds, 
        java.util.List<java.lang.String> labels
    ) {
        
        this.seeds = seeds;
        
        this.labels = labels;
    }
    
    public int seeds() {
        return this.seeds;
    }
    
    public java.util.List<java.lang.String> labels() {
        return this.labels;
    }
    public void setSeeds(int seeds) {
        this.seeds = seeds;
    }
    public void setLabels(java.util.List<java.lang.String> labels) {
        this.labels = labels;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof MigratedSeeds) {
            MigratedSeeds t = (MigratedSeeds) other;
            return (
              seeds == t.seeds && 
              
              java.util.Objects.equals(labels, t.labels)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.lang.Integer.hashCode(seeds);
        result = 31 * result + java.util.Objects.hashCode(labels);
        return result;
    }

    
    
    

}


