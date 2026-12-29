package uniffi.scaas_sdk;

/**
 * What [`Confidential::pqz_anon_availability`] says of a token's hidden deposits, for the pool's view and the deposit's screen.
 */
public class PqzAnonAvailability {
    private boolean available;
    /**
     * the continuation that does not fit
     */
    private java.lang.String entry;
    /**
     * where a verdict is what does not fit: the most signers of the verifier's dearest kind that do; 0: none
     */
    private java.lang.Short quorum;
    /**
     * no signer list the token accepts is reached from this configuration
     */
    private boolean unreached;

    public PqzAnonAvailability(
        boolean available, 
        java.lang.String entry, 
        java.lang.Short quorum, 
        boolean unreached
    ) {
        
        this.available = available;
        
        this.entry = entry;
        
        this.quorum = quorum;
        
        this.unreached = unreached;
    }
    
    public boolean available() {
        return this.available;
    }
    
    public java.lang.String entry() {
        return this.entry;
    }
    
    public java.lang.Short quorum() {
        return this.quorum;
    }
    
    public boolean unreached() {
        return this.unreached;
    }
    public void setAvailable(boolean available) {
        this.available = available;
    }
    public void setEntry(java.lang.String entry) {
        this.entry = entry;
    }
    public void setQuorum(java.lang.Short quorum) {
        this.quorum = quorum;
    }
    public void setUnreached(boolean unreached) {
        this.unreached = unreached;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof PqzAnonAvailability) {
            PqzAnonAvailability t = (PqzAnonAvailability) other;
            return (
              available == t.available && 
              
              java.util.Objects.equals(entry, t.entry) && 
              
              java.util.Objects.equals(quorum, t.quorum) && 
              
              unreached == t.unreached
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.lang.Boolean.hashCode(available);
        result = 31 * result + java.util.Objects.hashCode(entry);
        result = 31 * result + java.util.Objects.hashCode(quorum);
        result = 31 * result + java.lang.Boolean.hashCode(unreached);
        return result;
    }

    
    
    

}


