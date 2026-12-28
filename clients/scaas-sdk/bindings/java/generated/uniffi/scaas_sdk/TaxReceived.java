package uniffi.scaas_sdk;

/**
 * A taxed payment to the seller as the chain holds it.
 */
public class TaxReceived {
    private java.lang.String chainUid;
    private java.lang.String token;
    private java.lang.String entryRef;
    private long block;
    /**
     * the payer; `None`: paid from the pool, whose payer no state names
     */
    private java.lang.String from;
    private java.lang.String payee;
    private java.lang.String taxAccount;
    private java.lang.String payId;
    /**
     * the class the payment's record names
     */
    private byte taxClass;
    /**
     * that class and the other words the payment was held to, as they were when it landed
     */
    private TaxLanding landing;
    /**
     * the reference out of the payee's envelope, `None` without one it can open
     */
    private InvoiceReference reference;
    /**
     * public base units a shielded unit, decimal
     */
    private java.lang.String shieldScale;

    public TaxReceived(
        java.lang.String chainUid, 
        java.lang.String token, 
        java.lang.String entryRef, 
        long block, 
        java.lang.String from, 
        java.lang.String payee, 
        java.lang.String taxAccount, 
        java.lang.String payId, 
        byte taxClass, 
        TaxLanding landing, 
        InvoiceReference reference, 
        java.lang.String shieldScale
    ) {
        
        this.chainUid = chainUid;
        
        this.token = token;
        
        this.entryRef = entryRef;
        
        this.block = block;
        
        this.from = from;
        
        this.payee = payee;
        
        this.taxAccount = taxAccount;
        
        this.payId = payId;
        
        this.taxClass = taxClass;
        
        this.landing = landing;
        
        this.reference = reference;
        
        this.shieldScale = shieldScale;
    }
    
    public java.lang.String chainUid() {
        return this.chainUid;
    }
    
    public java.lang.String token() {
        return this.token;
    }
    
    public java.lang.String entryRef() {
        return this.entryRef;
    }
    
    public long block() {
        return this.block;
    }
    
    public java.lang.String from() {
        return this.from;
    }
    
    public java.lang.String payee() {
        return this.payee;
    }
    
    public java.lang.String taxAccount() {
        return this.taxAccount;
    }
    
    public java.lang.String payId() {
        return this.payId;
    }
    
    public byte taxClass() {
        return this.taxClass;
    }
    
    public TaxLanding landing() {
        return this.landing;
    }
    
    public InvoiceReference reference() {
        return this.reference;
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
    public void setEntryRef(java.lang.String entryRef) {
        this.entryRef = entryRef;
    }
    public void setBlock(long block) {
        this.block = block;
    }
    public void setFrom(java.lang.String from) {
        this.from = from;
    }
    public void setPayee(java.lang.String payee) {
        this.payee = payee;
    }
    public void setTaxAccount(java.lang.String taxAccount) {
        this.taxAccount = taxAccount;
    }
    public void setPayId(java.lang.String payId) {
        this.payId = payId;
    }
    public void setTaxClass(byte taxClass) {
        this.taxClass = taxClass;
    }
    public void setLanding(TaxLanding landing) {
        this.landing = landing;
    }
    public void setReference(InvoiceReference reference) {
        this.reference = reference;
    }
    public void setShieldScale(java.lang.String shieldScale) {
        this.shieldScale = shieldScale;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof TaxReceived) {
            TaxReceived t = (TaxReceived) other;
            return (
              java.util.Objects.equals(chainUid, t.chainUid) && 
              
              java.util.Objects.equals(token, t.token) && 
              
              java.util.Objects.equals(entryRef, t.entryRef) && 
              
              block == t.block && 
              
              java.util.Objects.equals(from, t.from) && 
              
              java.util.Objects.equals(payee, t.payee) && 
              
              java.util.Objects.equals(taxAccount, t.taxAccount) && 
              
              java.util.Objects.equals(payId, t.payId) && 
              
              taxClass == t.taxClass && 
              
              java.util.Objects.equals(landing, t.landing) && 
              
              java.util.Objects.equals(reference, t.reference) && 
              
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
        result = 31 * result + java.util.Objects.hashCode(entryRef);
        result = 31 * result + java.lang.Long.hashCode(block);
        result = 31 * result + java.util.Objects.hashCode(from);
        result = 31 * result + java.util.Objects.hashCode(payee);
        result = 31 * result + java.util.Objects.hashCode(taxAccount);
        result = 31 * result + java.util.Objects.hashCode(payId);
        result = 31 * result + java.lang.Byte.hashCode(taxClass);
        result = 31 * result + java.util.Objects.hashCode(landing);
        result = 31 * result + java.util.Objects.hashCode(reference);
        result = 31 * result + java.util.Objects.hashCode(shieldScale);
        return result;
    }

    
    
    

}


