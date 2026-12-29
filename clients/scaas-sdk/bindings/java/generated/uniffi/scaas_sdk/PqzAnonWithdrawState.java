package uniffi.scaas_sdk;

/**
 * A withdraw over all its attempts (PQP-0116 "When an operation ends").
 */
public class PqzAnonWithdrawState {
    private java.lang.String group;
    /**
     * the first spend's until it landed: what may still land, else how the last one ended. Then `Landed` only once each transaction it
     * owes has landed by an operation of this install ([`Confidential::pqz_anon_withdraw_owed`] says it by the chain's records); before
     * that its last attempt's, `InFlight` where none can land
     */
    private OpState state;
    /**
     * the contract functions still owed after a first spend that landed: `mtxPoolWithdrawStepB`, `mtxPoolLink`
     */
    private java.util.List<java.lang.String> owes;
    private java.util.List<PqzAnonAttempt> attempts;
    /**
     * a job of it read `dead`: no further first spend is built for it, a new withdraw is a new call
     */
    private boolean dead;

    public PqzAnonWithdrawState(
        java.lang.String group, 
        OpState state, 
        java.util.List<java.lang.String> owes, 
        java.util.List<PqzAnonAttempt> attempts, 
        boolean dead
    ) {
        
        this.group = group;
        
        this.state = state;
        
        this.owes = owes;
        
        this.attempts = attempts;
        
        this.dead = dead;
    }
    
    public java.lang.String group() {
        return this.group;
    }
    
    public OpState state() {
        return this.state;
    }
    
    public java.util.List<java.lang.String> owes() {
        return this.owes;
    }
    
    public java.util.List<PqzAnonAttempt> attempts() {
        return this.attempts;
    }
    
    public boolean dead() {
        return this.dead;
    }
    public void setGroup(java.lang.String group) {
        this.group = group;
    }
    public void setState(OpState state) {
        this.state = state;
    }
    public void setOwes(java.util.List<java.lang.String> owes) {
        this.owes = owes;
    }
    public void setAttempts(java.util.List<PqzAnonAttempt> attempts) {
        this.attempts = attempts;
    }
    public void setDead(boolean dead) {
        this.dead = dead;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof PqzAnonWithdrawState) {
            PqzAnonWithdrawState t = (PqzAnonWithdrawState) other;
            return (
              java.util.Objects.equals(group, t.group) && 
              
              java.util.Objects.equals(state, t.state) && 
              
              java.util.Objects.equals(owes, t.owes) && 
              
              java.util.Objects.equals(attempts, t.attempts) && 
              
              dead == t.dead
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(group);
        result = 31 * result + java.util.Objects.hashCode(state);
        result = 31 * result + java.util.Objects.hashCode(owes);
        result = 31 * result + java.util.Objects.hashCode(attempts);
        result = 31 * result + java.lang.Boolean.hashCode(dead);
        return result;
    }

    
    
    

}


