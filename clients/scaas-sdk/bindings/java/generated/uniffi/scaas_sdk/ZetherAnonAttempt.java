package uniffi.scaas_sdk;

/**
 * One attempt of a withdraw as [`super::Confidential::zether_anon_withdraw_state`] shows it.
 */
public class ZetherAnonAttempt {
    /**
     * the operation id its `submit` answered
     */
    private java.lang.String op;
    /**
     * by a chain fact alone: whatever its relayer answers, it may land until its last block
     */
    private OpState state;
    private java.lang.String relayer;
    private java.lang.String fee;
    private long validUntilBlock;
    /**
     * what its gateway reports of the job, its words: a hint that ends nothing
     */
    private java.lang.String job;
    private java.lang.String jobReason;
    /**
     * the payout and the change it was confirmed with; none while the wallet that keeps them is not open
     */
    private java.lang.String amount;
    private java.lang.String change;

    public ZetherAnonAttempt(
        java.lang.String op, 
        OpState state, 
        java.lang.String relayer, 
        java.lang.String fee, 
        long validUntilBlock, 
        java.lang.String job, 
        java.lang.String jobReason, 
        java.lang.String amount, 
        java.lang.String change
    ) {
        
        this.op = op;
        
        this.state = state;
        
        this.relayer = relayer;
        
        this.fee = fee;
        
        this.validUntilBlock = validUntilBlock;
        
        this.job = job;
        
        this.jobReason = jobReason;
        
        this.amount = amount;
        
        this.change = change;
    }
    
    public java.lang.String op() {
        return this.op;
    }
    
    public OpState state() {
        return this.state;
    }
    
    public java.lang.String relayer() {
        return this.relayer;
    }
    
    public java.lang.String fee() {
        return this.fee;
    }
    
    public long validUntilBlock() {
        return this.validUntilBlock;
    }
    
    public java.lang.String job() {
        return this.job;
    }
    
    public java.lang.String jobReason() {
        return this.jobReason;
    }
    
    public java.lang.String amount() {
        return this.amount;
    }
    
    public java.lang.String change() {
        return this.change;
    }
    public void setOp(java.lang.String op) {
        this.op = op;
    }
    public void setState(OpState state) {
        this.state = state;
    }
    public void setRelayer(java.lang.String relayer) {
        this.relayer = relayer;
    }
    public void setFee(java.lang.String fee) {
        this.fee = fee;
    }
    public void setValidUntilBlock(long validUntilBlock) {
        this.validUntilBlock = validUntilBlock;
    }
    public void setJob(java.lang.String job) {
        this.job = job;
    }
    public void setJobReason(java.lang.String jobReason) {
        this.jobReason = jobReason;
    }
    public void setAmount(java.lang.String amount) {
        this.amount = amount;
    }
    public void setChange(java.lang.String change) {
        this.change = change;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof ZetherAnonAttempt) {
            ZetherAnonAttempt t = (ZetherAnonAttempt) other;
            return (
              java.util.Objects.equals(op, t.op) && 
              
              java.util.Objects.equals(state, t.state) && 
              
              java.util.Objects.equals(relayer, t.relayer) && 
              
              java.util.Objects.equals(fee, t.fee) && 
              
              validUntilBlock == t.validUntilBlock && 
              
              java.util.Objects.equals(job, t.job) && 
              
              java.util.Objects.equals(jobReason, t.jobReason) && 
              
              java.util.Objects.equals(amount, t.amount) && 
              
              java.util.Objects.equals(change, t.change)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(op);
        result = 31 * result + java.util.Objects.hashCode(state);
        result = 31 * result + java.util.Objects.hashCode(relayer);
        result = 31 * result + java.util.Objects.hashCode(fee);
        result = 31 * result + java.lang.Long.hashCode(validUntilBlock);
        result = 31 * result + java.util.Objects.hashCode(job);
        result = 31 * result + java.util.Objects.hashCode(jobReason);
        result = 31 * result + java.util.Objects.hashCode(amount);
        result = 31 * result + java.util.Objects.hashCode(change);
        return result;
    }

    
    
    

}


