package uniffi.scaas_sdk;

/**
 * One copy for its second auditor to open to someone else.
 */
public class PqzSecondAuditorDisclosureRequest {
    private PqzSecondAuditorReadRequest entry;
    /**
     * the leg
     */
    private int index;

    public PqzSecondAuditorDisclosureRequest(
        PqzSecondAuditorReadRequest entry, 
        int index
    ) {
        
        this.entry = entry;
        
        this.index = index;
    }
    
    public PqzSecondAuditorReadRequest entry() {
        return this.entry;
    }
    
    public int index() {
        return this.index;
    }
    public void setEntry(PqzSecondAuditorReadRequest entry) {
        this.entry = entry;
    }
    public void setIndex(int index) {
        this.index = index;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof PqzSecondAuditorDisclosureRequest) {
            PqzSecondAuditorDisclosureRequest t = (PqzSecondAuditorDisclosureRequest) other;
            return (
              java.util.Objects.equals(entry, t.entry) && 
              
              index == t.index
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(entry);
        result = 31 * result + java.lang.Integer.hashCode(index);
        return result;
    }

    
    
    

}


