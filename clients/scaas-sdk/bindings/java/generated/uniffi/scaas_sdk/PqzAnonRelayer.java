package uniffi.scaas_sdk;

/**
 * What one relayer takes a withdraw for, each fee fixed by the first spend.
 */
public class PqzAnonRelayer {
    /**
     * `0x` + 40 hex
     */
    private java.lang.String relayer;
    /**
     * `0x` + 64 hex
     */
    private java.lang.String feeRecipient;
    private java.lang.String fee;
    /**
     * step B's; none: the payout has none
     */
    private java.lang.String feeB;
    /**
     * the auditor link's; none: the token has none
     */
    private java.lang.String feeL;

    public PqzAnonRelayer(
        java.lang.String relayer, 
        java.lang.String feeRecipient, 
        java.lang.String fee, 
        java.lang.String feeB, 
        java.lang.String feeL
    ) {
        
        this.relayer = relayer;
        
        this.feeRecipient = feeRecipient;
        
        this.fee = fee;
        
        this.feeB = feeB;
        
        this.feeL = feeL;
    }
    
    public java.lang.String relayer() {
        return this.relayer;
    }
    
    public java.lang.String feeRecipient() {
        return this.feeRecipient;
    }
    
    public java.lang.String fee() {
        return this.fee;
    }
    
    public java.lang.String feeB() {
        return this.feeB;
    }
    
    public java.lang.String feeL() {
        return this.feeL;
    }
    public void setRelayer(java.lang.String relayer) {
        this.relayer = relayer;
    }
    public void setFeeRecipient(java.lang.String feeRecipient) {
        this.feeRecipient = feeRecipient;
    }
    public void setFee(java.lang.String fee) {
        this.fee = fee;
    }
    public void setFeeB(java.lang.String feeB) {
        this.feeB = feeB;
    }
    public void setFeeL(java.lang.String feeL) {
        this.feeL = feeL;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof PqzAnonRelayer) {
            PqzAnonRelayer t = (PqzAnonRelayer) other;
            return (
              java.util.Objects.equals(relayer, t.relayer) && 
              
              java.util.Objects.equals(feeRecipient, t.feeRecipient) && 
              
              java.util.Objects.equals(fee, t.fee) && 
              
              java.util.Objects.equals(feeB, t.feeB) && 
              
              java.util.Objects.equals(feeL, t.feeL)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(relayer);
        result = 31 * result + java.util.Objects.hashCode(feeRecipient);
        result = 31 * result + java.util.Objects.hashCode(fee);
        result = 31 * result + java.util.Objects.hashCode(feeB);
        result = 31 * result + java.util.Objects.hashCode(feeL);
        return result;
    }

    
    
    

}


