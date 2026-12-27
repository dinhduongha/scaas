package uniffi.scaas_sdk;

/**
 * A taxed payment made from a note of these lines.
 */
public class ZetherAnonTaxPayment {
    /**
     * the line it was paid from
     */
    private long root;
    private java.lang.String nf;
    /**
     * the net, the tax and the hidden fee together
     */
    private ZetherAnonAmount total;
    /**
     * the public fee
     */
    private java.lang.String fee;
    /**
     * `None`: a note found after its spend was read (ZPX-0012); [`super::Confidential::zether_anon_replay`] recovers it
     */
    private ZetherAnonTaxDetail detail;

    public ZetherAnonTaxPayment(
        long root, 
        java.lang.String nf, 
        ZetherAnonAmount total, 
        java.lang.String fee, 
        ZetherAnonTaxDetail detail
    ) {
        
        this.root = root;
        
        this.nf = nf;
        
        this.total = total;
        
        this.fee = fee;
        
        this.detail = detail;
    }
    
    public long root() {
        return this.root;
    }
    
    public java.lang.String nf() {
        return this.nf;
    }
    
    public ZetherAnonAmount total() {
        return this.total;
    }
    
    public java.lang.String fee() {
        return this.fee;
    }
    
    public ZetherAnonTaxDetail detail() {
        return this.detail;
    }
    public void setRoot(long root) {
        this.root = root;
    }
    public void setNf(java.lang.String nf) {
        this.nf = nf;
    }
    public void setTotal(ZetherAnonAmount total) {
        this.total = total;
    }
    public void setFee(java.lang.String fee) {
        this.fee = fee;
    }
    public void setDetail(ZetherAnonTaxDetail detail) {
        this.detail = detail;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof ZetherAnonTaxPayment) {
            ZetherAnonTaxPayment t = (ZetherAnonTaxPayment) other;
            return (
              root == t.root && 
              
              java.util.Objects.equals(nf, t.nf) && 
              
              java.util.Objects.equals(total, t.total) && 
              
              java.util.Objects.equals(fee, t.fee) && 
              
              java.util.Objects.equals(detail, t.detail)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.lang.Long.hashCode(root);
        result = 31 * result + java.util.Objects.hashCode(nf);
        result = 31 * result + java.util.Objects.hashCode(total);
        result = 31 * result + java.util.Objects.hashCode(fee);
        result = 31 * result + java.util.Objects.hashCode(detail);
        return result;
    }

    
    
    

}


