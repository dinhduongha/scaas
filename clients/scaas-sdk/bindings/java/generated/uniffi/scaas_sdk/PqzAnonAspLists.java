package uniffi.scaas_sdk;

/**
 * The posted ASP roots' leaf lists a caller hands a scan (`NAMED_ASP`; PQP-0038, PQP-0092): the SDK fetches none.
 */
public class PqzAnonAspLists {
    /**
     * the most bytes a list may have, checked before any is parsed
     */
    private long limit;
    /**
     * each list whole, `0x` + hex of its records `u32be(position) ‖ label`, a label of 64 bytes
     */
    private java.util.List<java.lang.String> lists;

    public PqzAnonAspLists(
        long limit, 
        java.util.List<java.lang.String> lists
    ) {
        
        this.limit = limit;
        
        this.lists = lists;
    }
    
    public long limit() {
        return this.limit;
    }
    
    public java.util.List<java.lang.String> lists() {
        return this.lists;
    }
    public void setLimit(long limit) {
        this.limit = limit;
    }
    public void setLists(java.util.List<java.lang.String> lists) {
        this.lists = lists;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof PqzAnonAspLists) {
            PqzAnonAspLists t = (PqzAnonAspLists) other;
            return (
              limit == t.limit && 
              
              java.util.Objects.equals(lists, t.lists)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.lang.Long.hashCode(limit);
        result = 31 * result + java.util.Objects.hashCode(lists);
        return result;
    }

    
    
    

}


