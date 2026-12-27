package uniffi.scaas_sdk;

/**
 * A withdraw over all its attempts (ZAP-0077 "When an operation ends").
 */
public class ZetherAnonWithdrawState {
    private java.lang.String group;
    private OpState state;
    /**
     * in the order they were made
     */
    private java.util.List<ZetherAnonAttempt> attempts;
    /**
     * the attempts the landed record matches in every public field; more than one: the state does not say which relayer was
     * paid
     */
    private java.util.List<java.lang.String> landed;
    /**
     * the record names who was paid: a hidden payout's alone does
     */
    private boolean payoutProven;
    /**
     * the landed record's delivery is this change payee's
     */
    private boolean changeProven;
    /**
     * a job of it read `dead`: nothing more is built for it, a new withdraw is a new call (ZAP-0060)
     */
    private boolean dead;

    public ZetherAnonWithdrawState(
        java.lang.String group, 
        OpState state, 
        java.util.List<ZetherAnonAttempt> attempts, 
        java.util.List<java.lang.String> landed, 
        boolean payoutProven, 
        boolean changeProven, 
        boolean dead
    ) {
        
        this.group = group;
        
        this.state = state;
        
        this.attempts = attempts;
        
        this.landed = landed;
        
        this.payoutProven = payoutProven;
        
        this.changeProven = changeProven;
        
        this.dead = dead;
    }
    
    public java.lang.String group() {
        return this.group;
    }
    
    public OpState state() {
        return this.state;
    }
    
    public java.util.List<ZetherAnonAttempt> attempts() {
        return this.attempts;
    }
    
    public java.util.List<java.lang.String> landed() {
        return this.landed;
    }
    
    public boolean payoutProven() {
        return this.payoutProven;
    }
    
    public boolean changeProven() {
        return this.changeProven;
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
    public void setAttempts(java.util.List<ZetherAnonAttempt> attempts) {
        this.attempts = attempts;
    }
    public void setLanded(java.util.List<java.lang.String> landed) {
        this.landed = landed;
    }
    public void setPayoutProven(boolean payoutProven) {
        this.payoutProven = payoutProven;
    }
    public void setChangeProven(boolean changeProven) {
        this.changeProven = changeProven;
    }
    public void setDead(boolean dead) {
        this.dead = dead;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof ZetherAnonWithdrawState) {
            ZetherAnonWithdrawState t = (ZetherAnonWithdrawState) other;
            return (
              java.util.Objects.equals(group, t.group) && 
              
              java.util.Objects.equals(state, t.state) && 
              
              java.util.Objects.equals(attempts, t.attempts) && 
              
              java.util.Objects.equals(landed, t.landed) && 
              
              payoutProven == t.payoutProven && 
              
              changeProven == t.changeProven && 
              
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
        result = 31 * result + java.util.Objects.hashCode(attempts);
        result = 31 * result + java.util.Objects.hashCode(landed);
        result = 31 * result + java.lang.Boolean.hashCode(payoutProven);
        result = 31 * result + java.lang.Boolean.hashCode(changeProven);
        result = 31 * result + java.lang.Boolean.hashCode(dead);
        return result;
    }

    
    
    

}


