package uniffi.scaas_sdk;

/**
 * One payment as its second auditor reads it (SAU-0042).
 */
public class ZetherSecondAuditorRead {
    private ZetherSecondAuditorPlace place;
    /**
     * `None`: a payout of the pool, which names no payer
     */
    private ZetherSecondAuditorPayer payer;
    /**
     * the payment's reference, 32 bytes; 0: the payer gave none, and this payment is not told from an equal one
     */
    private java.lang.String payId;
    /**
     * the legs the second auditor has a copy of, each with its amount
     */
    private java.util.List<ZetherAuditLeg> legs;

    public ZetherSecondAuditorRead(
        ZetherSecondAuditorPlace place, 
        ZetherSecondAuditorPayer payer, 
        java.lang.String payId, 
        java.util.List<ZetherAuditLeg> legs
    ) {
        
        this.place = place;
        
        this.payer = payer;
        
        this.payId = payId;
        
        this.legs = legs;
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
    
    public java.util.List<ZetherAuditLeg> legs() {
        return this.legs;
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
    public void setLegs(java.util.List<ZetherAuditLeg> legs) {
        this.legs = legs;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof ZetherSecondAuditorRead) {
            ZetherSecondAuditorRead t = (ZetherSecondAuditorRead) other;
            return (
              java.util.Objects.equals(place, t.place) && 
              
              java.util.Objects.equals(payer, t.payer) && 
              
              java.util.Objects.equals(payId, t.payId) && 
              
              java.util.Objects.equals(legs, t.legs)
              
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
        result = 31 * result + java.util.Objects.hashCode(legs);
        return result;
    }

    
    
    

}


