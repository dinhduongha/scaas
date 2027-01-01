package uniffi.scaas_sdk;

/**
 * One copy for its second auditor to open to someone else.
 */
public class ZetherSecondAuditorDisclosureRequest {
    private ZetherSecondAuditorReadRequest entry;
    /**
     * the leg
     */
    private long index;

    public ZetherSecondAuditorDisclosureRequest(
        ZetherSecondAuditorReadRequest entry, 
        long index
    ) {
        
        this.entry = entry;
        
        this.index = index;
    }
    
    public ZetherSecondAuditorReadRequest entry() {
        return this.entry;
    }
    
    public long index() {
        return this.index;
    }
    public void setEntry(ZetherSecondAuditorReadRequest entry) {
        this.entry = entry;
    }
    public void setIndex(long index) {
        this.index = index;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof ZetherSecondAuditorDisclosureRequest) {
            ZetherSecondAuditorDisclosureRequest t = (ZetherSecondAuditorDisclosureRequest) other;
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
        result = 31 * result + java.lang.Long.hashCode(index);
        return result;
    }

    
    
    

}


