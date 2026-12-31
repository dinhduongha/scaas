package uniffi.scaas_sdk;

/**
 * A hidden fee that does not fit the connected chain where a public one does (SAU-0070): refused, never replaced. The payment with
 * the public fee is built only when the caller asks for that one.
 */
public class HiddenFeeFit {
    /**
     * the payment as asked, with the chain's limits; what fits is `WithoutHiddenFee`
     */
    private TaxFit hidden;
    /**
     * the same payment with a public fee in its place
     */
    private long publicRegularGas;
    private long publicTotalGas;

    public HiddenFeeFit(
        TaxFit hidden, 
        long publicRegularGas, 
        long publicTotalGas
    ) {
        
        this.hidden = hidden;
        
        this.publicRegularGas = publicRegularGas;
        
        this.publicTotalGas = publicTotalGas;
    }
    
    public TaxFit hidden() {
        return this.hidden;
    }
    
    public long publicRegularGas() {
        return this.publicRegularGas;
    }
    
    public long publicTotalGas() {
        return this.publicTotalGas;
    }
    public void setHidden(TaxFit hidden) {
        this.hidden = hidden;
    }
    public void setPublicRegularGas(long publicRegularGas) {
        this.publicRegularGas = publicRegularGas;
    }
    public void setPublicTotalGas(long publicTotalGas) {
        this.publicTotalGas = publicTotalGas;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof HiddenFeeFit) {
            HiddenFeeFit t = (HiddenFeeFit) other;
            return (
              java.util.Objects.equals(hidden, t.hidden) && 
              
              publicRegularGas == t.publicRegularGas && 
              
              publicTotalGas == t.publicTotalGas
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(hidden);
        result = 31 * result + java.lang.Long.hashCode(publicRegularGas);
        result = 31 * result + java.lang.Long.hashCode(publicTotalGas);
        return result;
    }

    
    
    

}


