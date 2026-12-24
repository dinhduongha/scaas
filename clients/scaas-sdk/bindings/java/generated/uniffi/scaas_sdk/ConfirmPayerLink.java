package uniffi.scaas_sdk;

/**
 * The confirmation a withdraw's self-relay asks (ZAP-0059): the account that will send it, as the display showed it beside
 * the withdrawal. The account is public, so the chain ties it to the withdrawal.
 */
public class ConfirmPayerLink {
    /**
     * the payer's address
     */
    private java.lang.String payer;

    public ConfirmPayerLink(
        java.lang.String payer
    ) {
        
        this.payer = payer;
    }
    
    public java.lang.String payer() {
        return this.payer;
    }
    public void setPayer(java.lang.String payer) {
        this.payer = payer;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof ConfirmPayerLink) {
            ConfirmPayerLink t = (ConfirmPayerLink) other;
            return (
              java.util.Objects.equals(payer, t.payer)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(payer);
        return result;
    }

    
    
    

}


