package uniffi.scaas_sdk;

/**
 * The taxed payments between `from` and `next`, a payment from the pool not among them.
 */
public class ZetherTaxSent {
    private java.util.List<ZetherTaxSentPayment> payments;
    /**
     * counters whose words do not hold together, whose amounts are above the bound, or whose payment has a second auditor, which
     * this list does not read yet: named, never a value
     */
    private long[] refused;
    /**
     * what the next call takes as `from`
     */
    private long next;
    /**
     * the account's last counter is read
     */
    private boolean complete;
    /**
     * the final block all of it was read at
     */
    private long block;
    private java.lang.String blockHash;

    public ZetherTaxSent(
        java.util.List<ZetherTaxSentPayment> payments, 
        long[] refused, 
        long next, 
        boolean complete, 
        long block, 
        java.lang.String blockHash
    ) {
        
        this.payments = payments;
        
        this.refused = refused;
        
        this.next = next;
        
        this.complete = complete;
        
        this.block = block;
        
        this.blockHash = blockHash;
    }
    
    public java.util.List<ZetherTaxSentPayment> payments() {
        return this.payments;
    }
    
    public long[] refused() {
        return this.refused;
    }
    
    public long next() {
        return this.next;
    }
    
    public boolean complete() {
        return this.complete;
    }
    
    public long block() {
        return this.block;
    }
    
    public java.lang.String blockHash() {
        return this.blockHash;
    }
    public void setPayments(java.util.List<ZetherTaxSentPayment> payments) {
        this.payments = payments;
    }
    public void setRefused(long[] refused) {
        this.refused = refused;
    }
    public void setNext(long next) {
        this.next = next;
    }
    public void setComplete(boolean complete) {
        this.complete = complete;
    }
    public void setBlock(long block) {
        this.block = block;
    }
    public void setBlockHash(java.lang.String blockHash) {
        this.blockHash = blockHash;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof ZetherTaxSent) {
            ZetherTaxSent t = (ZetherTaxSent) other;
            return (
              java.util.Objects.equals(payments, t.payments) && 
              
              java.util.Objects.equals(refused, t.refused) && 
              
              next == t.next && 
              
              complete == t.complete && 
              
              block == t.block && 
              
              java.util.Objects.equals(blockHash, t.blockHash)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(payments);
        result = 31 * result + java.util.Objects.hashCode(refused);
        result = 31 * result + java.lang.Long.hashCode(next);
        result = 31 * result + java.lang.Boolean.hashCode(complete);
        result = 31 * result + java.lang.Long.hashCode(block);
        result = 31 * result + java.util.Objects.hashCode(blockHash);
        return result;
    }

    
    
    

}


