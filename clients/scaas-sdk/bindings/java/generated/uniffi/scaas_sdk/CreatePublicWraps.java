package uniffi.scaas_sdk;

/**
 * [`Wallet::create_public_wraps`]'s request.
 */
public class CreatePublicWraps {
    private java.lang.String chain;
    /**
     * `0x` + 40 hex
     */
    private java.lang.String underlying;
    private WrapKind wrapKind;
    /**
     * the native `evm` key that sends the transactions itself, the caller's word (PWR-0013 rule 1)
     */
    private KeyRef payer;
    /**
     * the client's own record that the underlying charges the sender a fee on top of the amount (CTR-TOK-0011): refused
     * `UnderlyingFeeOnTop`, nothing built
     */
    private boolean underlyingFeeOnTop;

    public CreatePublicWraps(
        java.lang.String chain, 
        java.lang.String underlying, 
        WrapKind wrapKind, 
        KeyRef payer, 
        boolean underlyingFeeOnTop
    ) {
        
        this.chain = chain;
        
        this.underlying = underlying;
        
        this.wrapKind = wrapKind;
        
        this.payer = payer;
        
        this.underlyingFeeOnTop = underlyingFeeOnTop;
    }
    
    public java.lang.String chain() {
        return this.chain;
    }
    
    public java.lang.String underlying() {
        return this.underlying;
    }
    
    public WrapKind wrapKind() {
        return this.wrapKind;
    }
    
    public KeyRef payer() {
        return this.payer;
    }
    
    public boolean underlyingFeeOnTop() {
        return this.underlyingFeeOnTop;
    }
    public void setChain(java.lang.String chain) {
        this.chain = chain;
    }
    public void setUnderlying(java.lang.String underlying) {
        this.underlying = underlying;
    }
    public void setWrapKind(WrapKind wrapKind) {
        this.wrapKind = wrapKind;
    }
    public void setPayer(KeyRef payer) {
        this.payer = payer;
    }
    public void setUnderlyingFeeOnTop(boolean underlyingFeeOnTop) {
        this.underlyingFeeOnTop = underlyingFeeOnTop;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof CreatePublicWraps) {
            CreatePublicWraps t = (CreatePublicWraps) other;
            return (
              java.util.Objects.equals(chain, t.chain) && 
              
              java.util.Objects.equals(underlying, t.underlying) && 
              
              java.util.Objects.equals(wrapKind, t.wrapKind) && 
              
              java.util.Objects.equals(payer, t.payer) && 
              
              underlyingFeeOnTop == t.underlyingFeeOnTop
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(chain);
        result = 31 * result + java.util.Objects.hashCode(underlying);
        result = 31 * result + java.util.Objects.hashCode(wrapKind);
        result = 31 * result + java.util.Objects.hashCode(payer);
        result = 31 * result + java.lang.Boolean.hashCode(underlyingFeeOnTop);
        return result;
    }

    
    
    

}


