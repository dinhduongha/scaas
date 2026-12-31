package uniffi.scaas_sdk;

/**
 * A spend at its position in `poolSpends`.
 */
public class ZetherAnonAuditSpend {
    private long position;
    private java.lang.String nf;
    /**
     * 1 a withdraw, 2 a ragequit, 3 a withdraw of a hidden amount, 4 a taxed payment; 5 and 6 are 3 and 4 with a second auditor
     */
    private byte kind;
    /**
     * the token fee, decimal
     */
    private java.lang.String fee;
    private ZetherAnonAuditAmount payout;
    private ZetherAnonAuditLink link;

    public ZetherAnonAuditSpend(
        long position, 
        java.lang.String nf, 
        byte kind, 
        java.lang.String fee, 
        ZetherAnonAuditAmount payout, 
        ZetherAnonAuditLink link
    ) {
        
        this.position = position;
        
        this.nf = nf;
        
        this.kind = kind;
        
        this.fee = fee;
        
        this.payout = payout;
        
        this.link = link;
    }
    
    public long position() {
        return this.position;
    }
    
    public java.lang.String nf() {
        return this.nf;
    }
    
    public byte kind() {
        return this.kind;
    }
    
    public java.lang.String fee() {
        return this.fee;
    }
    
    public ZetherAnonAuditAmount payout() {
        return this.payout;
    }
    
    public ZetherAnonAuditLink link() {
        return this.link;
    }
    public void setPosition(long position) {
        this.position = position;
    }
    public void setNf(java.lang.String nf) {
        this.nf = nf;
    }
    public void setKind(byte kind) {
        this.kind = kind;
    }
    public void setFee(java.lang.String fee) {
        this.fee = fee;
    }
    public void setPayout(ZetherAnonAuditAmount payout) {
        this.payout = payout;
    }
    public void setLink(ZetherAnonAuditLink link) {
        this.link = link;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof ZetherAnonAuditSpend) {
            ZetherAnonAuditSpend t = (ZetherAnonAuditSpend) other;
            return (
              position == t.position && 
              
              java.util.Objects.equals(nf, t.nf) && 
              
              kind == t.kind && 
              
              java.util.Objects.equals(fee, t.fee) && 
              
              java.util.Objects.equals(payout, t.payout) && 
              
              java.util.Objects.equals(link, t.link)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.lang.Long.hashCode(position);
        result = 31 * result + java.util.Objects.hashCode(nf);
        result = 31 * result + java.lang.Byte.hashCode(kind);
        result = 31 * result + java.util.Objects.hashCode(fee);
        result = 31 * result + java.util.Objects.hashCode(payout);
        result = 31 * result + java.util.Objects.hashCode(link);
        return result;
    }

    
    
    

}


