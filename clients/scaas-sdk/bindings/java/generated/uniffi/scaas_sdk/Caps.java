package uniffi.scaas_sdk;

public class Caps {
    private java.lang.String maxFeePerGas;
    private java.lang.Long maxGas;
    private java.lang.String maxCost;

    public Caps(
        java.lang.String maxFeePerGas, 
        java.lang.Long maxGas, 
        java.lang.String maxCost
    ) {
        
        this.maxFeePerGas = maxFeePerGas;
        
        this.maxGas = maxGas;
        
        this.maxCost = maxCost;
    }
    
    public java.lang.String maxFeePerGas() {
        return this.maxFeePerGas;
    }
    
    public java.lang.Long maxGas() {
        return this.maxGas;
    }
    
    public java.lang.String maxCost() {
        return this.maxCost;
    }
    public void setMaxFeePerGas(java.lang.String maxFeePerGas) {
        this.maxFeePerGas = maxFeePerGas;
    }
    public void setMaxGas(java.lang.Long maxGas) {
        this.maxGas = maxGas;
    }
    public void setMaxCost(java.lang.String maxCost) {
        this.maxCost = maxCost;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof Caps) {
            Caps t = (Caps) other;
            return (
              java.util.Objects.equals(maxFeePerGas, t.maxFeePerGas) && 
              
              java.util.Objects.equals(maxGas, t.maxGas) && 
              
              java.util.Objects.equals(maxCost, t.maxCost)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(maxFeePerGas);
        result = 31 * result + java.util.Objects.hashCode(maxGas);
        result = 31 * result + java.util.Objects.hashCode(maxCost);
        return result;
    }

    
    
    

}


