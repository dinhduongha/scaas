package uniffi.scaas_sdk;

/**
 * `UAZetherTransferSingle`: `amount` from the holder's Zether account (`seed`, `account`) to `to_ua` (a registered Zether
 * UA), the proof valid until block `valid_until_block`.
 */
public class ZetherTransfer {
    private java.lang.String seed;
    private int account;
    private java.lang.String chain;
    private java.lang.String token;
    private java.lang.String batch;
    private java.lang.String toUa;
    private java.lang.String amount;
    private long validUntilBlock;
    private Envelope envelope;
    /**
     * the BSGS bits of the balance the proof needs (`None`: the facade's defaults)
     */
    private java.lang.Integer tableBits;
    private java.lang.Integer boundBits;
    /**
     * the auditor choice ([`ZetherAuditorChoice`]; `None`: the token's mode decides)
     */
    private ZetherAuditorChoice auditor;
    /**
     * whose auditor the payment names ([`ZetherAuditorOf`]; `None`: the sender's)
     */
    private ZetherAuditorOf auditorOf;
    /**
     * the check flag the sender signs (ABS-0015): 0 none, 1 the auditor is the sender's, 2 every recipient's
     */
    private byte auditorCheck;
    /**
     * the refused payment this one builds again, by its operation id: built on its nonce. Once that is spent: `PaymentLanded` where
     * one of its attempts landed, `PaymentNonceSpent` where another operation took it
     */
    private java.lang.String rebuilds;

    public ZetherTransfer(
        java.lang.String seed, 
        int account, 
        java.lang.String chain, 
        java.lang.String token, 
        java.lang.String batch, 
        java.lang.String toUa, 
        java.lang.String amount, 
        long validUntilBlock, 
        Envelope envelope, 
        java.lang.Integer tableBits, 
        java.lang.Integer boundBits, 
        ZetherAuditorChoice auditor, 
        ZetherAuditorOf auditorOf, 
        byte auditorCheck, 
        java.lang.String rebuilds
    ) {
        
        this.seed = seed;
        
        this.account = account;
        
        this.chain = chain;
        
        this.token = token;
        
        this.batch = batch;
        
        this.toUa = toUa;
        
        this.amount = amount;
        
        this.validUntilBlock = validUntilBlock;
        
        this.envelope = envelope;
        
        this.tableBits = tableBits;
        
        this.boundBits = boundBits;
        
        this.auditor = auditor;
        
        this.auditorOf = auditorOf;
        
        this.auditorCheck = auditorCheck;
        
        this.rebuilds = rebuilds;
    }
    
    public java.lang.String seed() {
        return this.seed;
    }
    
    public int account() {
        return this.account;
    }
    
    public java.lang.String chain() {
        return this.chain;
    }
    
    public java.lang.String token() {
        return this.token;
    }
    
    public java.lang.String batch() {
        return this.batch;
    }
    
    public java.lang.String toUa() {
        return this.toUa;
    }
    
    public java.lang.String amount() {
        return this.amount;
    }
    
    public long validUntilBlock() {
        return this.validUntilBlock;
    }
    
    public Envelope envelope() {
        return this.envelope;
    }
    
    public java.lang.Integer tableBits() {
        return this.tableBits;
    }
    
    public java.lang.Integer boundBits() {
        return this.boundBits;
    }
    
    public ZetherAuditorChoice auditor() {
        return this.auditor;
    }
    
    public ZetherAuditorOf auditorOf() {
        return this.auditorOf;
    }
    
    public byte auditorCheck() {
        return this.auditorCheck;
    }
    
    public java.lang.String rebuilds() {
        return this.rebuilds;
    }
    public void setSeed(java.lang.String seed) {
        this.seed = seed;
    }
    public void setAccount(int account) {
        this.account = account;
    }
    public void setChain(java.lang.String chain) {
        this.chain = chain;
    }
    public void setToken(java.lang.String token) {
        this.token = token;
    }
    public void setBatch(java.lang.String batch) {
        this.batch = batch;
    }
    public void setToUa(java.lang.String toUa) {
        this.toUa = toUa;
    }
    public void setAmount(java.lang.String amount) {
        this.amount = amount;
    }
    public void setValidUntilBlock(long validUntilBlock) {
        this.validUntilBlock = validUntilBlock;
    }
    public void setEnvelope(Envelope envelope) {
        this.envelope = envelope;
    }
    public void setTableBits(java.lang.Integer tableBits) {
        this.tableBits = tableBits;
    }
    public void setBoundBits(java.lang.Integer boundBits) {
        this.boundBits = boundBits;
    }
    public void setAuditor(ZetherAuditorChoice auditor) {
        this.auditor = auditor;
    }
    public void setAuditorOf(ZetherAuditorOf auditorOf) {
        this.auditorOf = auditorOf;
    }
    public void setAuditorCheck(byte auditorCheck) {
        this.auditorCheck = auditorCheck;
    }
    public void setRebuilds(java.lang.String rebuilds) {
        this.rebuilds = rebuilds;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof ZetherTransfer) {
            ZetherTransfer t = (ZetherTransfer) other;
            return (
              java.util.Objects.equals(seed, t.seed) && 
              
              account == t.account && 
              
              java.util.Objects.equals(chain, t.chain) && 
              
              java.util.Objects.equals(token, t.token) && 
              
              java.util.Objects.equals(batch, t.batch) && 
              
              java.util.Objects.equals(toUa, t.toUa) && 
              
              java.util.Objects.equals(amount, t.amount) && 
              
              validUntilBlock == t.validUntilBlock && 
              
              java.util.Objects.equals(envelope, t.envelope) && 
              
              java.util.Objects.equals(tableBits, t.tableBits) && 
              
              java.util.Objects.equals(boundBits, t.boundBits) && 
              
              java.util.Objects.equals(auditor, t.auditor) && 
              
              java.util.Objects.equals(auditorOf, t.auditorOf) && 
              
              auditorCheck == t.auditorCheck && 
              
              java.util.Objects.equals(rebuilds, t.rebuilds)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(seed);
        result = 31 * result + java.lang.Integer.hashCode(account);
        result = 31 * result + java.util.Objects.hashCode(chain);
        result = 31 * result + java.util.Objects.hashCode(token);
        result = 31 * result + java.util.Objects.hashCode(batch);
        result = 31 * result + java.util.Objects.hashCode(toUa);
        result = 31 * result + java.util.Objects.hashCode(amount);
        result = 31 * result + java.lang.Long.hashCode(validUntilBlock);
        result = 31 * result + java.util.Objects.hashCode(envelope);
        result = 31 * result + java.util.Objects.hashCode(tableBits);
        result = 31 * result + java.util.Objects.hashCode(boundBits);
        result = 31 * result + java.util.Objects.hashCode(auditor);
        result = 31 * result + java.util.Objects.hashCode(auditorOf);
        result = 31 * result + java.lang.Byte.hashCode(auditorCheck);
        result = 31 * result + java.util.Objects.hashCode(rebuilds);
        return result;
    }

    
    
    

}


