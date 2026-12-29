package uniffi.scaas_sdk;

public class HiddenMatch {
    private int index;
    private long createdMs;

    public HiddenMatch(
        int index, 
        long createdMs
    ) {
        
        this.index = index;
        
        this.createdMs = createdMs;
    }
    
    public int index() {
        return this.index;
    }
    
    public long createdMs() {
        return this.createdMs;
    }
    public void setIndex(int index) {
        this.index = index;
    }
    public void setCreatedMs(long createdMs) {
        this.createdMs = createdMs;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof HiddenMatch) {
            HiddenMatch t = (HiddenMatch) other;
            return (
              index == t.index && 
              
              createdMs == t.createdMs
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.lang.Integer.hashCode(index);
        result = 31 * result + java.lang.Long.hashCode(createdMs);
        return result;
    }

    
    
    

}


