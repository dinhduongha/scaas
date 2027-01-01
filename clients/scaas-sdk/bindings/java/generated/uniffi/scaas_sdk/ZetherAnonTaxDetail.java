package uniffi.scaas_sdk;

/**
 * What its payer recovers of a taxed payment from the pool's pages and its seed.
 */
public class ZetherAnonTaxDetail {
    private java.lang.String nf;
    private java.lang.String payee;
    private java.lang.String taxAccount;
    private java.lang.String feePayee;
    private byte taxClass;
    private java.lang.String payId;
    /**
     * the parts of the payment's `total` as the payer's own memo states them, so `unverified`: their sum alone is checked
     */
    private ZetherAnonAmount net;
    private ZetherAnonAmount tax;
    private ZetherAnonAmount hiddenFee;
    /**
     * what the envelopes to the payee and to the tax account hold
     */
    private ZetherAnonTaxReference payeeReference;
    private ZetherAnonTaxReference taxReference;
    /**
     * the second auditor the payment names; `None`: none
     */
    private ZetherSecondAuditorOf secondAuditor;

    public ZetherAnonTaxDetail(
        java.lang.String nf, 
        java.lang.String payee, 
        java.lang.String taxAccount, 
        java.lang.String feePayee, 
        byte taxClass, 
        java.lang.String payId, 
        ZetherAnonAmount net, 
        ZetherAnonAmount tax, 
        ZetherAnonAmount hiddenFee, 
        ZetherAnonTaxReference payeeReference, 
        ZetherAnonTaxReference taxReference, 
        ZetherSecondAuditorOf secondAuditor
    ) {
        
        this.nf = nf;
        
        this.payee = payee;
        
        this.taxAccount = taxAccount;
        
        this.feePayee = feePayee;
        
        this.taxClass = taxClass;
        
        this.payId = payId;
        
        this.net = net;
        
        this.tax = tax;
        
        this.hiddenFee = hiddenFee;
        
        this.payeeReference = payeeReference;
        
        this.taxReference = taxReference;
        
        this.secondAuditor = secondAuditor;
    }
    
    public java.lang.String nf() {
        return this.nf;
    }
    
    public java.lang.String payee() {
        return this.payee;
    }
    
    public java.lang.String taxAccount() {
        return this.taxAccount;
    }
    
    public java.lang.String feePayee() {
        return this.feePayee;
    }
    
    public byte taxClass() {
        return this.taxClass;
    }
    
    public java.lang.String payId() {
        return this.payId;
    }
    
    public ZetherAnonAmount net() {
        return this.net;
    }
    
    public ZetherAnonAmount tax() {
        return this.tax;
    }
    
    public ZetherAnonAmount hiddenFee() {
        return this.hiddenFee;
    }
    
    public ZetherAnonTaxReference payeeReference() {
        return this.payeeReference;
    }
    
    public ZetherAnonTaxReference taxReference() {
        return this.taxReference;
    }
    
    public ZetherSecondAuditorOf secondAuditor() {
        return this.secondAuditor;
    }
    public void setNf(java.lang.String nf) {
        this.nf = nf;
    }
    public void setPayee(java.lang.String payee) {
        this.payee = payee;
    }
    public void setTaxAccount(java.lang.String taxAccount) {
        this.taxAccount = taxAccount;
    }
    public void setFeePayee(java.lang.String feePayee) {
        this.feePayee = feePayee;
    }
    public void setTaxClass(byte taxClass) {
        this.taxClass = taxClass;
    }
    public void setPayId(java.lang.String payId) {
        this.payId = payId;
    }
    public void setNet(ZetherAnonAmount net) {
        this.net = net;
    }
    public void setTax(ZetherAnonAmount tax) {
        this.tax = tax;
    }
    public void setHiddenFee(ZetherAnonAmount hiddenFee) {
        this.hiddenFee = hiddenFee;
    }
    public void setPayeeReference(ZetherAnonTaxReference payeeReference) {
        this.payeeReference = payeeReference;
    }
    public void setTaxReference(ZetherAnonTaxReference taxReference) {
        this.taxReference = taxReference;
    }
    public void setSecondAuditor(ZetherSecondAuditorOf secondAuditor) {
        this.secondAuditor = secondAuditor;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof ZetherAnonTaxDetail) {
            ZetherAnonTaxDetail t = (ZetherAnonTaxDetail) other;
            return (
              java.util.Objects.equals(nf, t.nf) && 
              
              java.util.Objects.equals(payee, t.payee) && 
              
              java.util.Objects.equals(taxAccount, t.taxAccount) && 
              
              java.util.Objects.equals(feePayee, t.feePayee) && 
              
              taxClass == t.taxClass && 
              
              java.util.Objects.equals(payId, t.payId) && 
              
              java.util.Objects.equals(net, t.net) && 
              
              java.util.Objects.equals(tax, t.tax) && 
              
              java.util.Objects.equals(hiddenFee, t.hiddenFee) && 
              
              java.util.Objects.equals(payeeReference, t.payeeReference) && 
              
              java.util.Objects.equals(taxReference, t.taxReference) && 
              
              java.util.Objects.equals(secondAuditor, t.secondAuditor)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(nf);
        result = 31 * result + java.util.Objects.hashCode(payee);
        result = 31 * result + java.util.Objects.hashCode(taxAccount);
        result = 31 * result + java.util.Objects.hashCode(feePayee);
        result = 31 * result + java.lang.Byte.hashCode(taxClass);
        result = 31 * result + java.util.Objects.hashCode(payId);
        result = 31 * result + java.util.Objects.hashCode(net);
        result = 31 * result + java.util.Objects.hashCode(tax);
        result = 31 * result + java.util.Objects.hashCode(hiddenFee);
        result = 31 * result + java.util.Objects.hashCode(payeeReference);
        result = 31 * result + java.util.Objects.hashCode(taxReference);
        result = 31 * result + java.util.Objects.hashCode(secondAuditor);
        return result;
    }

    
    
    

}


