package uniffi.scaas_sdk;

/**
 * A write for the application's own server to post as a job (`POST /v1/jobs`, kind `call`; NODE-JOB-0028), which names its own
 * deadline and credential there: this SDK holds neither. Every field is public data. Whoever posts it can land it or delay it, and can
 * change nothing: the registry checks the signature over every argument, and the proof against the record.
 */
public class RegistryJob {
    /**
     * `setPqzScopedKey` or `storePqzScopedPop`
     */
    private java.lang.String entry;
    /**
     * the registry the write goes to
     */
    private java.lang.String contract;
    /**
     * every argument by its name, as JSON
     */
    private java.lang.String args;
    /**
     * the last block the registry takes it in; `None`: it has none
     */
    private java.lang.Long validUntilBlock;

    public RegistryJob(
        java.lang.String entry, 
        java.lang.String contract, 
        java.lang.String args, 
        java.lang.Long validUntilBlock
    ) {
        
        this.entry = entry;
        
        this.contract = contract;
        
        this.args = args;
        
        this.validUntilBlock = validUntilBlock;
    }
    
    public java.lang.String entry() {
        return this.entry;
    }
    
    public java.lang.String contract() {
        return this.contract;
    }
    
    public java.lang.String args() {
        return this.args;
    }
    
    public java.lang.Long validUntilBlock() {
        return this.validUntilBlock;
    }
    public void setEntry(java.lang.String entry) {
        this.entry = entry;
    }
    public void setContract(java.lang.String contract) {
        this.contract = contract;
    }
    public void setArgs(java.lang.String args) {
        this.args = args;
    }
    public void setValidUntilBlock(java.lang.Long validUntilBlock) {
        this.validUntilBlock = validUntilBlock;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof RegistryJob) {
            RegistryJob t = (RegistryJob) other;
            return (
              java.util.Objects.equals(entry, t.entry) && 
              
              java.util.Objects.equals(contract, t.contract) && 
              
              java.util.Objects.equals(args, t.args) && 
              
              java.util.Objects.equals(validUntilBlock, t.validUntilBlock)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(entry);
        result = 31 * result + java.util.Objects.hashCode(contract);
        result = 31 * result + java.util.Objects.hashCode(args);
        result = 31 * result + java.util.Objects.hashCode(validUntilBlock);
        return result;
    }

    
    
    

}


