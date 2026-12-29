package uniffi.scaas_sdk;

/**
 * The reference string a chain's pool proofs are made with, as far as this process has it.
 */
public class ZetherAnonReference {
    /**
     * its bytes, the length a load holds a source to
     */
    private long size;
    /**
     * the bytes that arrived from the source asked last: never above `size`, and never less than before under one `start`
     */
    private long received;
    /**
     * the sources asked so far in this process; one more: `received` began again, at another source or in another load
     */
    private int start;
    private boolean loaded;

    public ZetherAnonReference(
        long size, 
        long received, 
        int start, 
        boolean loaded
    ) {
        
        this.size = size;
        
        this.received = received;
        
        this.start = start;
        
        this.loaded = loaded;
    }
    
    public long size() {
        return this.size;
    }
    
    public long received() {
        return this.received;
    }
    
    public int start() {
        return this.start;
    }
    
    public boolean loaded() {
        return this.loaded;
    }
    public void setSize(long size) {
        this.size = size;
    }
    public void setReceived(long received) {
        this.received = received;
    }
    public void setStart(int start) {
        this.start = start;
    }
    public void setLoaded(boolean loaded) {
        this.loaded = loaded;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof ZetherAnonReference) {
            ZetherAnonReference t = (ZetherAnonReference) other;
            return (
              size == t.size && 
              
              received == t.received && 
              
              start == t.start && 
              
              loaded == t.loaded
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.lang.Long.hashCode(size);
        result = 31 * result + java.lang.Long.hashCode(received);
        result = 31 * result + java.lang.Integer.hashCode(start);
        result = 31 * result + java.lang.Boolean.hashCode(loaded);
        return result;
    }

    
    
    

}


