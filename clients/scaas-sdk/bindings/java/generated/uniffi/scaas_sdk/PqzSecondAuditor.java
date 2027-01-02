package uniffi.scaas_sdk;

/**
 * A second auditor the payer names on one payment (SAU-0070): it reads that payment beside the token's own auditor, and its UA is
 * public on the payment for good.
 */
public class PqzSecondAuditor {
    private java.lang.String ua;
    /**
     * the commitment to the payment's reference (`metaPayId`, `0x` + 64 hex), public on the chain; `None`: 0, no reference. A taxed
     * payment takes none here: its own reference is the one
     */
    private java.lang.String payId;
    /**
     * the word of the review ([`PqzSecondReview`]) the person confirmed. A review takes none; a payment without it is
     * `ConfirmationMissing`
     */
    private java.lang.String confirm;

    public PqzSecondAuditor(
        java.lang.String ua, 
        java.lang.String payId, 
        java.lang.String confirm
    ) {
        
        this.ua = ua;
        
        this.payId = payId;
        
        this.confirm = confirm;
    }
    
    public java.lang.String ua() {
        return this.ua;
    }
    
    public java.lang.String payId() {
        return this.payId;
    }
    
    public java.lang.String confirm() {
        return this.confirm;
    }
    public void setUa(java.lang.String ua) {
        this.ua = ua;
    }
    public void setPayId(java.lang.String payId) {
        this.payId = payId;
    }
    public void setConfirm(java.lang.String confirm) {
        this.confirm = confirm;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof PqzSecondAuditor) {
            PqzSecondAuditor t = (PqzSecondAuditor) other;
            return (
              java.util.Objects.equals(ua, t.ua) && 
              
              java.util.Objects.equals(payId, t.payId) && 
              
              java.util.Objects.equals(confirm, t.confirm)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(ua);
        result = 31 * result + java.util.Objects.hashCode(payId);
        result = 31 * result + java.util.Objects.hashCode(confirm);
        return result;
    }

    
    
    

}


