package uniffi.scaas_sdk;

/**
 * An entry that passed every check of the reader, with no amount: nothing was decrypted.
 */
public class ZetherSecondAuditorChecked {
    private ZetherSecondAuditorPlace place;
    private ZetherSecondAuditorPayer payer;
    private java.lang.String payId;
    /**
     * the payees whose leg the second auditor has a copy of
     */
    private java.util.List<java.lang.String> payees;

    public ZetherSecondAuditorChecked(
        ZetherSecondAuditorPlace place, 
        ZetherSecondAuditorPayer payer, 
        java.lang.String payId, 
        java.util.List<java.lang.String> payees
    ) {
        
        this.place = place;
        
        this.payer = payer;
        
        this.payId = payId;
        
        this.payees = payees;
    }
    
    public ZetherSecondAuditorPlace place() {
        return this.place;
    }
    
    public ZetherSecondAuditorPayer payer() {
        return this.payer;
    }
    
    public java.lang.String payId() {
        return this.payId;
    }
    
    public java.util.List<java.lang.String> payees() {
        return this.payees;
    }
    public void setPlace(ZetherSecondAuditorPlace place) {
        this.place = place;
    }
    public void setPayer(ZetherSecondAuditorPayer payer) {
        this.payer = payer;
    }
    public void setPayId(java.lang.String payId) {
        this.payId = payId;
    }
    public void setPayees(java.util.List<java.lang.String> payees) {
        this.payees = payees;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof ZetherSecondAuditorChecked) {
            ZetherSecondAuditorChecked t = (ZetherSecondAuditorChecked) other;
            return (
              java.util.Objects.equals(place, t.place) && 
              
              java.util.Objects.equals(payer, t.payer) && 
              
              java.util.Objects.equals(payId, t.payId) && 
              
              java.util.Objects.equals(payees, t.payees)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(place);
        result = 31 * result + java.util.Objects.hashCode(payer);
        result = 31 * result + java.util.Objects.hashCode(payId);
        result = 31 * result + java.util.Objects.hashCode(payees);
        return result;
    }

    
    
    

}


