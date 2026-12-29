package uniffi.scaas_sdk;

/**
 * Why a payment does not fit: its two figures, the chain's two limits (`regular_cap` `None`: the chain names none) and what
 * would fit.
 */
public class TaxFit {
    private long regularGas;
    /**
     * regular and state gas together
     */
    private long totalGas;
    private java.lang.Long regularCap;
    private long blockGasLimit;
    private java.util.List<TaxFitOffer> fits;

    public TaxFit(
        long regularGas, 
        long totalGas, 
        java.lang.Long regularCap, 
        long blockGasLimit, 
        java.util.List<TaxFitOffer> fits
    ) {
        
        this.regularGas = regularGas;
        
        this.totalGas = totalGas;
        
        this.regularCap = regularCap;
        
        this.blockGasLimit = blockGasLimit;
        
        this.fits = fits;
    }
    
    public long regularGas() {
        return this.regularGas;
    }
    
    public long totalGas() {
        return this.totalGas;
    }
    
    public java.lang.Long regularCap() {
        return this.regularCap;
    }
    
    public long blockGasLimit() {
        return this.blockGasLimit;
    }
    
    public java.util.List<TaxFitOffer> fits() {
        return this.fits;
    }
    public void setRegularGas(long regularGas) {
        this.regularGas = regularGas;
    }
    public void setTotalGas(long totalGas) {
        this.totalGas = totalGas;
    }
    public void setRegularCap(java.lang.Long regularCap) {
        this.regularCap = regularCap;
    }
    public void setBlockGasLimit(long blockGasLimit) {
        this.blockGasLimit = blockGasLimit;
    }
    public void setFits(java.util.List<TaxFitOffer> fits) {
        this.fits = fits;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof TaxFit) {
            TaxFit t = (TaxFit) other;
            return (
              regularGas == t.regularGas && 
              
              totalGas == t.totalGas && 
              
              java.util.Objects.equals(regularCap, t.regularCap) && 
              
              blockGasLimit == t.blockGasLimit && 
              
              java.util.Objects.equals(fits, t.fits)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.lang.Long.hashCode(regularGas);
        result = 31 * result + java.lang.Long.hashCode(totalGas);
        result = 31 * result + java.util.Objects.hashCode(regularCap);
        result = 31 * result + java.lang.Long.hashCode(blockGasLimit);
        result = 31 * result + java.util.Objects.hashCode(fits);
        return result;
    }

    
    
    

}


