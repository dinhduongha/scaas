package uniffi.scaas_sdk;

/**
 * What [`UserProfiles::import`] applies: the review's settings confirmed by item id, and the new passphrase's KDF
 * parameters (`None`: 64 MiB / 3).
 */
public class ImportChoices {
    private int[] confirm;
    private KdfParams kdf;

    public ImportChoices(
        int[] confirm, 
        KdfParams kdf
    ) {
        
        this.confirm = confirm;
        
        this.kdf = kdf;
    }
    
    public int[] confirm() {
        return this.confirm;
    }
    
    public KdfParams kdf() {
        return this.kdf;
    }
    public void setConfirm(int[] confirm) {
        this.confirm = confirm;
    }
    public void setKdf(KdfParams kdf) {
        this.kdf = kdf;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof ImportChoices) {
            ImportChoices t = (ImportChoices) other;
            return (
              java.util.Objects.equals(confirm, t.confirm) && 
              
              java.util.Objects.equals(kdf, t.kdf)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(confirm);
        result = 31 * result + java.util.Objects.hashCode(kdf);
        return result;
    }

    
    
    

}


