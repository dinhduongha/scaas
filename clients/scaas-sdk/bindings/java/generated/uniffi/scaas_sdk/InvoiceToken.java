package uniffi.scaas_sdk;

/**
 * What the invoice is read against: the payment's chain and token, the buyer, the token's classes in force and its scale.
 */
public class InvoiceToken {
    private java.lang.String chainUid;
    private java.lang.String token;
    private java.lang.String buyer;
    private java.util.List<TaxClassView> classes;
    /**
     * public base units a shielded unit, decimal
     */
    private java.lang.String shieldScale;

    public InvoiceToken(
        java.lang.String chainUid, 
        java.lang.String token, 
        java.lang.String buyer, 
        java.util.List<TaxClassView> classes, 
        java.lang.String shieldScale
    ) {
        
        this.chainUid = chainUid;
        
        this.token = token;
        
        this.buyer = buyer;
        
        this.classes = classes;
        
        this.shieldScale = shieldScale;
    }
    
    public java.lang.String chainUid() {
        return this.chainUid;
    }
    
    public java.lang.String token() {
        return this.token;
    }
    
    public java.lang.String buyer() {
        return this.buyer;
    }
    
    public java.util.List<TaxClassView> classes() {
        return this.classes;
    }
    
    public java.lang.String shieldScale() {
        return this.shieldScale;
    }
    public void setChainUid(java.lang.String chainUid) {
        this.chainUid = chainUid;
    }
    public void setToken(java.lang.String token) {
        this.token = token;
    }
    public void setBuyer(java.lang.String buyer) {
        this.buyer = buyer;
    }
    public void setClasses(java.util.List<TaxClassView> classes) {
        this.classes = classes;
    }
    public void setShieldScale(java.lang.String shieldScale) {
        this.shieldScale = shieldScale;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof InvoiceToken) {
            InvoiceToken t = (InvoiceToken) other;
            return (
              java.util.Objects.equals(chainUid, t.chainUid) && 
              
              java.util.Objects.equals(token, t.token) && 
              
              java.util.Objects.equals(buyer, t.buyer) && 
              
              java.util.Objects.equals(classes, t.classes) && 
              
              java.util.Objects.equals(shieldScale, t.shieldScale)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(chainUid);
        result = 31 * result + java.util.Objects.hashCode(token);
        result = 31 * result + java.util.Objects.hashCode(buyer);
        result = 31 * result + java.util.Objects.hashCode(classes);
        result = 31 * result + java.util.Objects.hashCode(shieldScale);
        return result;
    }

    
    
    

}


