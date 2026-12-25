package uniffi.scaas_sdk;

/**
 * An invoice as its seller hands it over.
 */
public class ZetherTaxInvoice {
    private TaxInvoice invoice;
    /**
     * the seller's Zether key `Y` and its signature, `0x` hex; both or neither
     */
    private java.lang.String key;
    private java.lang.String signature;

    public ZetherTaxInvoice(
        TaxInvoice invoice, 
        java.lang.String key, 
        java.lang.String signature
    ) {
        
        this.invoice = invoice;
        
        this.key = key;
        
        this.signature = signature;
    }
    
    public TaxInvoice invoice() {
        return this.invoice;
    }
    
    public java.lang.String key() {
        return this.key;
    }
    
    public java.lang.String signature() {
        return this.signature;
    }
    public void setInvoice(TaxInvoice invoice) {
        this.invoice = invoice;
    }
    public void setKey(java.lang.String key) {
        this.key = key;
    }
    public void setSignature(java.lang.String signature) {
        this.signature = signature;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof ZetherTaxInvoice) {
            ZetherTaxInvoice t = (ZetherTaxInvoice) other;
            return (
              java.util.Objects.equals(invoice, t.invoice) && 
              
              java.util.Objects.equals(key, t.key) && 
              
              java.util.Objects.equals(signature, t.signature)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(invoice);
        result = 31 * result + java.util.Objects.hashCode(key);
        result = 31 * result + java.util.Objects.hashCode(signature);
        return result;
    }

    
    
    

}


