package uniffi.scaas_sdk;

/**
 * A base row's per-byte part (owner 2026-11-19, ruling B): `gas` (whole gas, rounded up) for each byte of the operation's
 * variable-length `input`: `meta.body` (a pay entry's `PayMeta` body, as encoded), `data` (`mtxExecute`'s call data) or
 * `calldata` (the transaction row's, entry `transaction` kind `evm`: the price of a byte of the transaction's calldata) or
 * `args.env` (an app call's bytes argument `env`, which the entry keeps in state: `GAS_KEPT_INPUTS`).
 */
public class GasPerByte {
    private java.lang.String input;
    private long gas;
    /**
     * the regular part of `gas` (EIP-8037), on a row with a `regular` figure only: the rest is the state gas of a byte the
     * entry keeps; `None`: `gas` counted whole on the regular side
     */
    private java.lang.Long regular;
    /**
     * the largest length the row was measured at; a longer input is `GasCountUnknown`; `None`: a part that names none
     */
    private java.lang.Long measuredMax;

    public GasPerByte(
        java.lang.String input, 
        long gas, 
        java.lang.Long regular, 
        java.lang.Long measuredMax
    ) {
        
        this.input = input;
        
        this.gas = gas;
        
        this.regular = regular;
        
        this.measuredMax = measuredMax;
    }
    
    public java.lang.String input() {
        return this.input;
    }
    
    public long gas() {
        return this.gas;
    }
    
    public java.lang.Long regular() {
        return this.regular;
    }
    
    public java.lang.Long measuredMax() {
        return this.measuredMax;
    }
    public void setInput(java.lang.String input) {
        this.input = input;
    }
    public void setGas(long gas) {
        this.gas = gas;
    }
    public void setRegular(java.lang.Long regular) {
        this.regular = regular;
    }
    public void setMeasuredMax(java.lang.Long measuredMax) {
        this.measuredMax = measuredMax;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof GasPerByte) {
            GasPerByte t = (GasPerByte) other;
            return (
              java.util.Objects.equals(input, t.input) && 
              
              gas == t.gas && 
              
              java.util.Objects.equals(regular, t.regular) && 
              
              java.util.Objects.equals(measuredMax, t.measuredMax)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(input);
        result = 31 * result + java.lang.Long.hashCode(gas);
        result = 31 * result + java.util.Objects.hashCode(regular);
        result = 31 * result + java.util.Objects.hashCode(measuredMax);
        return result;
    }

    
    
    

}


