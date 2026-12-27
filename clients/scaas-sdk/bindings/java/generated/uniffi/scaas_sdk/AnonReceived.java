package uniffi.scaas_sdk;

/**
 * What a submit did.
 */
public class AnonReceived {
    /**
     * the operation of the registry write sent
     */
    private java.lang.String op;
    /**
     * the payment request issued (ZAP-0055's or PQP-0092's named fields as JSON text), for the payer over any channel
     */
    private java.lang.String request;
    /**
     * the group id its later steps are owed under; none: nothing is left
     */
    private java.lang.String owed;

    public AnonReceived(
        java.lang.String op, 
        java.lang.String request, 
        java.lang.String owed
    ) {
        
        this.op = op;
        
        this.request = request;
        
        this.owed = owed;
    }
    
    public java.lang.String op() {
        return this.op;
    }
    
    public java.lang.String request() {
        return this.request;
    }
    
    public java.lang.String owed() {
        return this.owed;
    }
    public void setOp(java.lang.String op) {
        this.op = op;
    }
    public void setRequest(java.lang.String request) {
        this.request = request;
    }
    public void setOwed(java.lang.String owed) {
        this.owed = owed;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof AnonReceived) {
            AnonReceived t = (AnonReceived) other;
            return (
              java.util.Objects.equals(op, t.op) && 
              
              java.util.Objects.equals(request, t.request) && 
              
              java.util.Objects.equals(owed, t.owed)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(op);
        result = 31 * result + java.util.Objects.hashCode(request);
        result = 31 * result + java.util.Objects.hashCode(owed);
        return result;
    }

    
    
    

}


