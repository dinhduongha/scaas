package uniffi.scaas_sdk;

/**
 * The payees of a payment with both auditors and how many the token takes in one (`secondAuditorBothMaxPayees()`).
 */
public class PayeesOverCap {
    private long payees;
    private long cap;

    public PayeesOverCap(
        long payees, 
        long cap
    ) {
        
        this.payees = payees;
        
        this.cap = cap;
    }
    
    public long payees() {
        return this.payees;
    }
    
    public long cap() {
        return this.cap;
    }
    public void setPayees(long payees) {
        this.payees = payees;
    }
    public void setCap(long cap) {
        this.cap = cap;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof PayeesOverCap) {
            PayeesOverCap t = (PayeesOverCap) other;
            return (
              payees == t.payees && 
              
              cap == t.cap
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.lang.Long.hashCode(payees);
        result = 31 * result + java.lang.Long.hashCode(cap);
        return result;
    }

    
    
    

}


