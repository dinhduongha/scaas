package uniffi.scaas_sdk;

/**
 * The second auditor's opening of one copy (SAU-0050): a proof of the amount for the token's `verifyTransferAmountSecondAuditor`.
 */
public class PqzSecondAuditorDisclosure {
    private PqzSecondAuditorPlace place;
    private int index;
    /**
     * decimal, in shielded units
     */
    private java.lang.String amount;
    /**
     * the opening's kind at that view
     */
    private byte kind;
    /**
     * the version the entry records of the key it is opened under
     */
    private long keyVersion;
    private java.lang.String opening;

    public PqzSecondAuditorDisclosure(
        PqzSecondAuditorPlace place, 
        int index, 
        java.lang.String amount, 
        byte kind, 
        long keyVersion, 
        java.lang.String opening
    ) {
        
        this.place = place;
        
        this.index = index;
        
        this.amount = amount;
        
        this.kind = kind;
        
        this.keyVersion = keyVersion;
        
        this.opening = opening;
    }
    
    public PqzSecondAuditorPlace place() {
        return this.place;
    }
    
    public int index() {
        return this.index;
    }
    
    public java.lang.String amount() {
        return this.amount;
    }
    
    public byte kind() {
        return this.kind;
    }
    
    public long keyVersion() {
        return this.keyVersion;
    }
    
    public java.lang.String opening() {
        return this.opening;
    }
    public void setPlace(PqzSecondAuditorPlace place) {
        this.place = place;
    }
    public void setIndex(int index) {
        this.index = index;
    }
    public void setAmount(java.lang.String amount) {
        this.amount = amount;
    }
    public void setKind(byte kind) {
        this.kind = kind;
    }
    public void setKeyVersion(long keyVersion) {
        this.keyVersion = keyVersion;
    }
    public void setOpening(java.lang.String opening) {
        this.opening = opening;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof PqzSecondAuditorDisclosure) {
            PqzSecondAuditorDisclosure t = (PqzSecondAuditorDisclosure) other;
            return (
              java.util.Objects.equals(place, t.place) && 
              
              index == t.index && 
              
              java.util.Objects.equals(amount, t.amount) && 
              
              kind == t.kind && 
              
              keyVersion == t.keyVersion && 
              
              java.util.Objects.equals(opening, t.opening)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(place);
        result = 31 * result + java.lang.Integer.hashCode(index);
        result = 31 * result + java.util.Objects.hashCode(amount);
        result = 31 * result + java.lang.Byte.hashCode(kind);
        result = 31 * result + java.lang.Long.hashCode(keyVersion);
        result = 31 * result + java.util.Objects.hashCode(opening);
        return result;
    }

    
    
    

}


