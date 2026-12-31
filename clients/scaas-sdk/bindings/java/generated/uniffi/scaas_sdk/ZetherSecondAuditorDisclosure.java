package uniffi.scaas_sdk;

/**
 * The second auditor's opening of one copy (SAU-0050): a proof of the amount, which binds the chain and the token. Of a payment from a
 * balance the token's disclosure contract checks it; of a payout of the pool, whoever receives it, against the credit's record.
 */
public class ZetherSecondAuditorDisclosure {
    private ZetherSecondAuditorPlace place;
    private long index;
    /**
     * decimal, in shielded units
     */
    private java.lang.String amount;
    /**
     * the opening's kind at the disclosure contract
     */
    private byte kind;
    private java.lang.String opening;

    public ZetherSecondAuditorDisclosure(
        ZetherSecondAuditorPlace place, 
        long index, 
        java.lang.String amount, 
        byte kind, 
        java.lang.String opening
    ) {
        
        this.place = place;
        
        this.index = index;
        
        this.amount = amount;
        
        this.kind = kind;
        
        this.opening = opening;
    }
    
    public ZetherSecondAuditorPlace place() {
        return this.place;
    }
    
    public long index() {
        return this.index;
    }
    
    public java.lang.String amount() {
        return this.amount;
    }
    
    public byte kind() {
        return this.kind;
    }
    
    public java.lang.String opening() {
        return this.opening;
    }
    public void setPlace(ZetherSecondAuditorPlace place) {
        this.place = place;
    }
    public void setIndex(long index) {
        this.index = index;
    }
    public void setAmount(java.lang.String amount) {
        this.amount = amount;
    }
    public void setKind(byte kind) {
        this.kind = kind;
    }
    public void setOpening(java.lang.String opening) {
        this.opening = opening;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof ZetherSecondAuditorDisclosure) {
            ZetherSecondAuditorDisclosure t = (ZetherSecondAuditorDisclosure) other;
            return (
              java.util.Objects.equals(place, t.place) && 
              
              index == t.index && 
              
              java.util.Objects.equals(amount, t.amount) && 
              
              kind == t.kind && 
              
              java.util.Objects.equals(opening, t.opening)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(place);
        result = 31 * result + java.lang.Long.hashCode(index);
        result = 31 * result + java.util.Objects.hashCode(amount);
        result = 31 * result + java.lang.Byte.hashCode(kind);
        result = 31 * result + java.util.Objects.hashCode(opening);
        return result;
    }

    
    
    

}


