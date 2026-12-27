package uniffi.scaas_sdk;

/**
 * The notice of payment by UA beside a late dedication (ARCH-POS-0031 "Payment by UA after a late dedication").
 */
public class AnonPaymentNotice {
    /**
     * the version of the token's latest published request, the one payers by UA use; none: no request is published and
     * payment by UA is unavailable
     */
    private java.lang.Long published;
    /**
     * a signed request that did not land yet: anyone may land it
     */
    private boolean pending;

    public AnonPaymentNotice(
        java.lang.Long published, 
        boolean pending
    ) {
        
        this.published = published;
        
        this.pending = pending;
    }
    
    public java.lang.Long published() {
        return this.published;
    }
    
    public boolean pending() {
        return this.pending;
    }
    public void setPublished(java.lang.Long published) {
        this.published = published;
    }
    public void setPending(boolean pending) {
        this.pending = pending;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof AnonPaymentNotice) {
            AnonPaymentNotice t = (AnonPaymentNotice) other;
            return (
              java.util.Objects.equals(published, t.published) && 
              
              pending == t.pending
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(published);
        result = 31 * result + java.lang.Boolean.hashCode(pending);
        return result;
    }

    
    
    

}


