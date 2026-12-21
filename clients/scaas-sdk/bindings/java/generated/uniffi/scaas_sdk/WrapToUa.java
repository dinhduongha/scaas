package uniffi.scaas_sdk;

public class WrapToUa {
    private KeyRef signer;
    private java.lang.String chain;
    /**
     * the contract (`0x` + 40 hex): a token, or a mandate wallet
     */
    private java.lang.String contract;
    /**
     * the lane, decimal
     */
    private java.lang.String batch;
    private java.lang.String underlying;
    private java.lang.String amount;
    private java.lang.String to;
    /**
     * the client's record that the underlying charges the sender a fee on top of the amount (PWR-0015):
     * set, the request is refused `UnderlyingFeeOnTop` before anything is read, built or signed
     */
    private boolean underlyingFeeOnTop;
    private Envelope envelope;

    public WrapToUa(
        KeyRef signer, 
        java.lang.String chain, 
        java.lang.String contract, 
        java.lang.String batch, 
        java.lang.String underlying, 
        java.lang.String amount, 
        java.lang.String to, 
        boolean underlyingFeeOnTop, 
        Envelope envelope
    ) {
        
        this.signer = signer;
        
        this.chain = chain;
        
        this.contract = contract;
        
        this.batch = batch;
        
        this.underlying = underlying;
        
        this.amount = amount;
        
        this.to = to;
        
        this.underlyingFeeOnTop = underlyingFeeOnTop;
        
        this.envelope = envelope;
    }
    
    public KeyRef signer() {
        return this.signer;
    }
    
    public java.lang.String chain() {
        return this.chain;
    }
    
    public java.lang.String contract() {
        return this.contract;
    }
    
    public java.lang.String batch() {
        return this.batch;
    }
    
    public java.lang.String underlying() {
        return this.underlying;
    }
    
    public java.lang.String amount() {
        return this.amount;
    }
    
    public java.lang.String to() {
        return this.to;
    }
    
    public boolean underlyingFeeOnTop() {
        return this.underlyingFeeOnTop;
    }
    
    public Envelope envelope() {
        return this.envelope;
    }
    public void setSigner(KeyRef signer) {
        this.signer = signer;
    }
    public void setChain(java.lang.String chain) {
        this.chain = chain;
    }
    public void setContract(java.lang.String contract) {
        this.contract = contract;
    }
    public void setBatch(java.lang.String batch) {
        this.batch = batch;
    }
    public void setUnderlying(java.lang.String underlying) {
        this.underlying = underlying;
    }
    public void setAmount(java.lang.String amount) {
        this.amount = amount;
    }
    public void setTo(java.lang.String to) {
        this.to = to;
    }
    public void setUnderlyingFeeOnTop(boolean underlyingFeeOnTop) {
        this.underlyingFeeOnTop = underlyingFeeOnTop;
    }
    public void setEnvelope(Envelope envelope) {
        this.envelope = envelope;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof WrapToUa) {
            WrapToUa t = (WrapToUa) other;
            return (
              java.util.Objects.equals(signer, t.signer) && 
              
              java.util.Objects.equals(chain, t.chain) && 
              
              java.util.Objects.equals(contract, t.contract) && 
              
              java.util.Objects.equals(batch, t.batch) && 
              
              java.util.Objects.equals(underlying, t.underlying) && 
              
              java.util.Objects.equals(amount, t.amount) && 
              
              java.util.Objects.equals(to, t.to) && 
              
              underlyingFeeOnTop == t.underlyingFeeOnTop && 
              
              java.util.Objects.equals(envelope, t.envelope)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(signer);
        result = 31 * result + java.util.Objects.hashCode(chain);
        result = 31 * result + java.util.Objects.hashCode(contract);
        result = 31 * result + java.util.Objects.hashCode(batch);
        result = 31 * result + java.util.Objects.hashCode(underlying);
        result = 31 * result + java.util.Objects.hashCode(amount);
        result = 31 * result + java.util.Objects.hashCode(to);
        result = 31 * result + java.lang.Boolean.hashCode(underlyingFeeOnTop);
        result = 31 * result + java.util.Objects.hashCode(envelope);
        return result;
    }

    
    
    

}


