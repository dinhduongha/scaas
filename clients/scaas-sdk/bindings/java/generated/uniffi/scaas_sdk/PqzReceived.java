package uniffi.scaas_sdk;

/**
 * One credit of the UA.
 */
public class PqzReceived {
    private long keyVersion;
    private long index;
    /**
     * the block it was credited in
     */
    private long block;
    /**
     * decimal, in shielded units, of the UA's own leg; `None`: not read, never 0
     */
    private java.lang.String amount;
    private PqzUnread unread;
    private PqzReceivedFrom from;

    public PqzReceived(
        long keyVersion, 
        long index, 
        long block, 
        java.lang.String amount, 
        PqzUnread unread, 
        PqzReceivedFrom from
    ) {
        
        this.keyVersion = keyVersion;
        
        this.index = index;
        
        this.block = block;
        
        this.amount = amount;
        
        this.unread = unread;
        
        this.from = from;
    }
    
    public long keyVersion() {
        return this.keyVersion;
    }
    
    public long index() {
        return this.index;
    }
    
    public long block() {
        return this.block;
    }
    
    public java.lang.String amount() {
        return this.amount;
    }
    
    public PqzUnread unread() {
        return this.unread;
    }
    
    public PqzReceivedFrom from() {
        return this.from;
    }
    public void setKeyVersion(long keyVersion) {
        this.keyVersion = keyVersion;
    }
    public void setIndex(long index) {
        this.index = index;
    }
    public void setBlock(long block) {
        this.block = block;
    }
    public void setAmount(java.lang.String amount) {
        this.amount = amount;
    }
    public void setUnread(PqzUnread unread) {
        this.unread = unread;
    }
    public void setFrom(PqzReceivedFrom from) {
        this.from = from;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof PqzReceived) {
            PqzReceived t = (PqzReceived) other;
            return (
              keyVersion == t.keyVersion && 
              
              index == t.index && 
              
              block == t.block && 
              
              java.util.Objects.equals(amount, t.amount) && 
              
              java.util.Objects.equals(unread, t.unread) && 
              
              java.util.Objects.equals(from, t.from)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.lang.Long.hashCode(keyVersion);
        result = 31 * result + java.lang.Long.hashCode(index);
        result = 31 * result + java.lang.Long.hashCode(block);
        result = 31 * result + java.util.Objects.hashCode(amount);
        result = 31 * result + java.util.Objects.hashCode(unread);
        result = 31 * result + java.util.Objects.hashCode(from);
        return result;
    }

    
    
    

}


