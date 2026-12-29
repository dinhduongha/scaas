package uniffi.scaas_sdk;

/**
 * What a delete loses (spec §10): the seeds of the profile's keystore and how many have no backup (`backup: pending`).
 */
public class DeletePreview {
    private int seeds;
    private int unbacked;

    public DeletePreview(
        int seeds, 
        int unbacked
    ) {
        
        this.seeds = seeds;
        
        this.unbacked = unbacked;
    }
    
    public int seeds() {
        return this.seeds;
    }
    
    public int unbacked() {
        return this.unbacked;
    }
    public void setSeeds(int seeds) {
        this.seeds = seeds;
    }
    public void setUnbacked(int unbacked) {
        this.unbacked = unbacked;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof DeletePreview) {
            DeletePreview t = (DeletePreview) other;
            return (
              seeds == t.seeds && 
              
              unbacked == t.unbacked
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.lang.Integer.hashCode(seeds);
        result = 31 * result + java.lang.Integer.hashCode(unbacked);
        return result;
    }

    
    
    

}


