package uniffi.scaas_sdk;

/**
 * `set_passphrase`'s confirm of a migrated "default"'s seeds: the count the user was shown ([`UserProfile::migrated_seeds`]).
 */
public class ConfirmMigratedSeeds {
    private int seeds;

    public ConfirmMigratedSeeds(
        int seeds
    ) {
        
        this.seeds = seeds;
    }
    
    public int seeds() {
        return this.seeds;
    }
    public void setSeeds(int seeds) {
        this.seeds = seeds;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof ConfirmMigratedSeeds) {
            ConfirmMigratedSeeds t = (ConfirmMigratedSeeds) other;
            return (
              seeds == t.seeds
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.lang.Integer.hashCode(seeds);
        return result;
    }

    
    
    

}


