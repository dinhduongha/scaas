package uniffi.scaas_sdk;

/**
 * One write of an unsigned registration as its reviewer sees it.
 */
public class UnsignedWrite {
    private java.lang.String entry;
    /**
     * every named field, a signature still to make among them as empty
     */
    private java.util.List<ReviewField> review;
    /**
     * the gas table's figure at the longest signature the signer makes: the gas limit and its regular part
     */
    private StepGas gas;
    /**
     * the most the transaction can cost, in wei, at the fees read for this review
     */
    private java.lang.String maxCost;
    /**
     * how many signatures of the UA it takes
     */
    private int signatures;

    public UnsignedWrite(
        java.lang.String entry, 
        java.util.List<ReviewField> review, 
        StepGas gas, 
        java.lang.String maxCost, 
        int signatures
    ) {
        
        this.entry = entry;
        
        this.review = review;
        
        this.gas = gas;
        
        this.maxCost = maxCost;
        
        this.signatures = signatures;
    }
    
    public java.lang.String entry() {
        return this.entry;
    }
    
    public java.util.List<ReviewField> review() {
        return this.review;
    }
    
    public StepGas gas() {
        return this.gas;
    }
    
    public java.lang.String maxCost() {
        return this.maxCost;
    }
    
    public int signatures() {
        return this.signatures;
    }
    public void setEntry(java.lang.String entry) {
        this.entry = entry;
    }
    public void setReview(java.util.List<ReviewField> review) {
        this.review = review;
    }
    public void setGas(StepGas gas) {
        this.gas = gas;
    }
    public void setMaxCost(java.lang.String maxCost) {
        this.maxCost = maxCost;
    }
    public void setSignatures(int signatures) {
        this.signatures = signatures;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof UnsignedWrite) {
            UnsignedWrite t = (UnsignedWrite) other;
            return (
              java.util.Objects.equals(entry, t.entry) && 
              
              java.util.Objects.equals(review, t.review) && 
              
              java.util.Objects.equals(gas, t.gas) && 
              
              java.util.Objects.equals(maxCost, t.maxCost) && 
              
              signatures == t.signatures
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(entry);
        result = 31 * result + java.util.Objects.hashCode(review);
        result = 31 * result + java.util.Objects.hashCode(gas);
        result = 31 * result + java.util.Objects.hashCode(maxCost);
        result = 31 * result + java.lang.Integer.hashCode(signatures);
        return result;
    }

    
    
    

}


