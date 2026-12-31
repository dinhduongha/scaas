package uniffi.scaas_sdk;

/**
 * A taxed confidential payment from the holder's Zether account (`seed`, `account`).
 */
public class ZetherTaxPayment {
    private java.lang.String seed;
    private int account;
    private java.lang.String chain;
    private java.lang.String token;
    private java.lang.String batch;
    /**
     * the caller's id of this payment, one for every try of it: what the payment is encrypted to is read once under it
     */
    private java.lang.String payment;
    private ZetherTaxPay pay;
    private ZetherHiddenFee hiddenFee;
    /**
     * the hidden-fee accounts of other relayers a retry may turn to: read and kept with the payment's own
     */
    private java.util.List<java.lang.String> relayers;
    /**
     * give the auditor its copy where the token leaves it to the payer (`None`: the token's default)
     */
    private ZetherAuditorChoice auditor;
    /**
     * whose auditor the payment names (`None`: the sender's); the recipient's side is the payee's alone
     */
    private ZetherAuditorOf auditorOf;
    /**
     * 0 none, 1 the auditor is the sender's, 2 the payee's
     */
    private byte auditorCheck;
    private ZetherTaxReference reference;
    private long validUntilBlock;
    private Envelope envelope;
    /**
     * other accounts to ask about in the same read, each what the payee is asked, in one order: that read does not show which of
     * them is paid; nothing of them is kept
     */
    private java.util.List<java.lang.String> readWith;
    /**
     * the BSGS table and bound bits (`None`: the facade's defaults for this target)
     */
    private java.lang.Integer tableBits;
    private java.lang.Integer boundBits;
    /**
     * the UA of a second auditor for this payment alone, which reads the payee's leg (SAU-0070; `None`: none, and the SDK never
     * proposes one). The review says who it is and what it learns, and its word covers that
     */
    private java.lang.String secondAuditor;

    public ZetherTaxPayment(
        java.lang.String seed, 
        int account, 
        java.lang.String chain, 
        java.lang.String token, 
        java.lang.String batch, 
        java.lang.String payment, 
        ZetherTaxPay pay, 
        ZetherHiddenFee hiddenFee, 
        java.util.List<java.lang.String> relayers, 
        ZetherAuditorChoice auditor, 
        ZetherAuditorOf auditorOf, 
        byte auditorCheck, 
        ZetherTaxReference reference, 
        long validUntilBlock, 
        Envelope envelope, 
        java.util.List<java.lang.String> readWith, 
        java.lang.Integer tableBits, 
        java.lang.Integer boundBits, 
        java.lang.String secondAuditor
    ) {
        
        this.seed = seed;
        
        this.account = account;
        
        this.chain = chain;
        
        this.token = token;
        
        this.batch = batch;
        
        this.payment = payment;
        
        this.pay = pay;
        
        this.hiddenFee = hiddenFee;
        
        this.relayers = relayers;
        
        this.auditor = auditor;
        
        this.auditorOf = auditorOf;
        
        this.auditorCheck = auditorCheck;
        
        this.reference = reference;
        
        this.validUntilBlock = validUntilBlock;
        
        this.envelope = envelope;
        
        this.readWith = readWith;
        
        this.tableBits = tableBits;
        
        this.boundBits = boundBits;
        
        this.secondAuditor = secondAuditor;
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
    
    public java.lang.String payment() {
        return this.payment;
    }
    
    public ZetherTaxPay pay() {
        return this.pay;
    }
    
    public ZetherHiddenFee hiddenFee() {
        return this.hiddenFee;
    }
    
    public java.util.List<java.lang.String> relayers() {
        return this.relayers;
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
    
    public ZetherTaxReference reference() {
        return this.reference;
    }
    
    public long validUntilBlock() {
        return this.validUntilBlock;
    }
    
    public Envelope envelope() {
        return this.envelope;
    }
    
    public java.util.List<java.lang.String> readWith() {
        return this.readWith;
    }
    
    public java.lang.Integer tableBits() {
        return this.tableBits;
    }
    
    public java.lang.Integer boundBits() {
        return this.boundBits;
    }
    
    public java.lang.String secondAuditor() {
        return this.secondAuditor;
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
    public void setPayment(java.lang.String payment) {
        this.payment = payment;
    }
    public void setPay(ZetherTaxPay pay) {
        this.pay = pay;
    }
    public void setHiddenFee(ZetherHiddenFee hiddenFee) {
        this.hiddenFee = hiddenFee;
    }
    public void setRelayers(java.util.List<java.lang.String> relayers) {
        this.relayers = relayers;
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
    public void setReference(ZetherTaxReference reference) {
        this.reference = reference;
    }
    public void setValidUntilBlock(long validUntilBlock) {
        this.validUntilBlock = validUntilBlock;
    }
    public void setEnvelope(Envelope envelope) {
        this.envelope = envelope;
    }
    public void setReadWith(java.util.List<java.lang.String> readWith) {
        this.readWith = readWith;
    }
    public void setTableBits(java.lang.Integer tableBits) {
        this.tableBits = tableBits;
    }
    public void setBoundBits(java.lang.Integer boundBits) {
        this.boundBits = boundBits;
    }
    public void setSecondAuditor(java.lang.String secondAuditor) {
        this.secondAuditor = secondAuditor;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof ZetherTaxPayment) {
            ZetherTaxPayment t = (ZetherTaxPayment) other;
            return (
              java.util.Objects.equals(seed, t.seed) && 
              
              account == t.account && 
              
              java.util.Objects.equals(chain, t.chain) && 
              
              java.util.Objects.equals(token, t.token) && 
              
              java.util.Objects.equals(batch, t.batch) && 
              
              java.util.Objects.equals(payment, t.payment) && 
              
              java.util.Objects.equals(pay, t.pay) && 
              
              java.util.Objects.equals(hiddenFee, t.hiddenFee) && 
              
              java.util.Objects.equals(relayers, t.relayers) && 
              
              java.util.Objects.equals(auditor, t.auditor) && 
              
              java.util.Objects.equals(auditorOf, t.auditorOf) && 
              
              auditorCheck == t.auditorCheck && 
              
              java.util.Objects.equals(reference, t.reference) && 
              
              validUntilBlock == t.validUntilBlock && 
              
              java.util.Objects.equals(envelope, t.envelope) && 
              
              java.util.Objects.equals(readWith, t.readWith) && 
              
              java.util.Objects.equals(tableBits, t.tableBits) && 
              
              java.util.Objects.equals(boundBits, t.boundBits) && 
              
              java.util.Objects.equals(secondAuditor, t.secondAuditor)
              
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
        result = 31 * result + java.util.Objects.hashCode(payment);
        result = 31 * result + java.util.Objects.hashCode(pay);
        result = 31 * result + java.util.Objects.hashCode(hiddenFee);
        result = 31 * result + java.util.Objects.hashCode(relayers);
        result = 31 * result + java.util.Objects.hashCode(auditor);
        result = 31 * result + java.util.Objects.hashCode(auditorOf);
        result = 31 * result + java.lang.Byte.hashCode(auditorCheck);
        result = 31 * result + java.util.Objects.hashCode(reference);
        result = 31 * result + java.lang.Long.hashCode(validUntilBlock);
        result = 31 * result + java.util.Objects.hashCode(envelope);
        result = 31 * result + java.util.Objects.hashCode(readWith);
        result = 31 * result + java.util.Objects.hashCode(tableBits);
        result = 31 * result + java.util.Objects.hashCode(boundBits);
        result = 31 * result + java.util.Objects.hashCode(secondAuditor);
        return result;
    }

    
    
    

}


