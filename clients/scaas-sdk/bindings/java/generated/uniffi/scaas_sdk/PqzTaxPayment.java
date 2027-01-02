package uniffi.scaas_sdk;

/**
 * A taxed confidential payment from the holder's account (the UA key `signer`, PQZ key version `key_version`).
 */
public class PqzTaxPayment {
    private KeyRef signer;
    private java.lang.String chain;
    private java.lang.String token;
    private java.lang.String batch;
    private long keyVersion;
    /**
     * the caller's id of this payment, one for every try of it: what the payment is encrypted to is read once under it
     */
    private java.lang.String payment;
    private PqzTaxPay pay;
    private PqzHiddenFee hiddenFee;
    /**
     * give the auditor its copy where the token leaves it to the payer
     */
    private boolean audited;
    private PqzTaxReference reference;
    private long validUntilBlock;
    private Envelope envelope;
    /**
     * other sellers to ask about in the same read: it may reduce what the node learns and guarantees nothing (an envelope's own
     * read names its reader); no answer about them is kept
     */
    private java.util.List<java.lang.String> readWith;
    /**
     * read by the agreement of three nodes or more even with a node of the user's own: what an envelope to an `msig` needs.
     * `TAX_READ_UNVERIFIED` where the chain profile lists fewer than three
     */
    private boolean readAgreed;
    /**
     * the operations [`PqzTaxReview::paid`] named, once the person saw that this reference, or this payment, is already paid and
     * goes on
     */
    private java.util.List<java.lang.String> paidConfirmed;
    /**
     * the holder's word on the exposure of its key of `token`, on a token of its own key without the opening alone: what it holds there
     * is decrypted under that key. Shown to the holder before; none: not given
     */
    private AcceptPqzTokenKeyExposure acceptTokenKeyExposure;
    /**
     * a second auditor for this payment, named by the payer alone (SAU-0070): [`PqzTaxReview::second`] is what it will do, and the
     * payment takes its word. It names no reference of its own: the payment's is the one
     */
    private PqzSecondAuditor secondAuditor;

    public PqzTaxPayment(
        KeyRef signer, 
        java.lang.String chain, 
        java.lang.String token, 
        java.lang.String batch, 
        long keyVersion, 
        java.lang.String payment, 
        PqzTaxPay pay, 
        PqzHiddenFee hiddenFee, 
        boolean audited, 
        PqzTaxReference reference, 
        long validUntilBlock, 
        Envelope envelope, 
        java.util.List<java.lang.String> readWith, 
        boolean readAgreed, 
        java.util.List<java.lang.String> paidConfirmed, 
        AcceptPqzTokenKeyExposure acceptTokenKeyExposure, 
        PqzSecondAuditor secondAuditor
    ) {
        
        this.signer = signer;
        
        this.chain = chain;
        
        this.token = token;
        
        this.batch = batch;
        
        this.keyVersion = keyVersion;
        
        this.payment = payment;
        
        this.pay = pay;
        
        this.hiddenFee = hiddenFee;
        
        this.audited = audited;
        
        this.reference = reference;
        
        this.validUntilBlock = validUntilBlock;
        
        this.envelope = envelope;
        
        this.readWith = readWith;
        
        this.readAgreed = readAgreed;
        
        this.paidConfirmed = paidConfirmed;
        
        this.acceptTokenKeyExposure = acceptTokenKeyExposure;
        
        this.secondAuditor = secondAuditor;
    }
    
    public KeyRef signer() {
        return this.signer;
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
    
    public long keyVersion() {
        return this.keyVersion;
    }
    
    public java.lang.String payment() {
        return this.payment;
    }
    
    public PqzTaxPay pay() {
        return this.pay;
    }
    
    public PqzHiddenFee hiddenFee() {
        return this.hiddenFee;
    }
    
    public boolean audited() {
        return this.audited;
    }
    
    public PqzTaxReference reference() {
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
    
    public boolean readAgreed() {
        return this.readAgreed;
    }
    
    public java.util.List<java.lang.String> paidConfirmed() {
        return this.paidConfirmed;
    }
    
    public AcceptPqzTokenKeyExposure acceptTokenKeyExposure() {
        return this.acceptTokenKeyExposure;
    }
    
    public PqzSecondAuditor secondAuditor() {
        return this.secondAuditor;
    }
    public void setSigner(KeyRef signer) {
        this.signer = signer;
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
    public void setKeyVersion(long keyVersion) {
        this.keyVersion = keyVersion;
    }
    public void setPayment(java.lang.String payment) {
        this.payment = payment;
    }
    public void setPay(PqzTaxPay pay) {
        this.pay = pay;
    }
    public void setHiddenFee(PqzHiddenFee hiddenFee) {
        this.hiddenFee = hiddenFee;
    }
    public void setAudited(boolean audited) {
        this.audited = audited;
    }
    public void setReference(PqzTaxReference reference) {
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
    public void setReadAgreed(boolean readAgreed) {
        this.readAgreed = readAgreed;
    }
    public void setPaidConfirmed(java.util.List<java.lang.String> paidConfirmed) {
        this.paidConfirmed = paidConfirmed;
    }
    public void setAcceptTokenKeyExposure(AcceptPqzTokenKeyExposure acceptTokenKeyExposure) {
        this.acceptTokenKeyExposure = acceptTokenKeyExposure;
    }
    public void setSecondAuditor(PqzSecondAuditor secondAuditor) {
        this.secondAuditor = secondAuditor;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof PqzTaxPayment) {
            PqzTaxPayment t = (PqzTaxPayment) other;
            return (
              java.util.Objects.equals(signer, t.signer) && 
              
              java.util.Objects.equals(chain, t.chain) && 
              
              java.util.Objects.equals(token, t.token) && 
              
              java.util.Objects.equals(batch, t.batch) && 
              
              keyVersion == t.keyVersion && 
              
              java.util.Objects.equals(payment, t.payment) && 
              
              java.util.Objects.equals(pay, t.pay) && 
              
              java.util.Objects.equals(hiddenFee, t.hiddenFee) && 
              
              audited == t.audited && 
              
              java.util.Objects.equals(reference, t.reference) && 
              
              validUntilBlock == t.validUntilBlock && 
              
              java.util.Objects.equals(envelope, t.envelope) && 
              
              java.util.Objects.equals(readWith, t.readWith) && 
              
              readAgreed == t.readAgreed && 
              
              java.util.Objects.equals(paidConfirmed, t.paidConfirmed) && 
              
              java.util.Objects.equals(acceptTokenKeyExposure, t.acceptTokenKeyExposure) && 
              
              java.util.Objects.equals(secondAuditor, t.secondAuditor)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(signer);
        result = 31 * result + java.util.Objects.hashCode(chain);
        result = 31 * result + java.util.Objects.hashCode(token);
        result = 31 * result + java.util.Objects.hashCode(batch);
        result = 31 * result + java.lang.Long.hashCode(keyVersion);
        result = 31 * result + java.util.Objects.hashCode(payment);
        result = 31 * result + java.util.Objects.hashCode(pay);
        result = 31 * result + java.util.Objects.hashCode(hiddenFee);
        result = 31 * result + java.lang.Boolean.hashCode(audited);
        result = 31 * result + java.util.Objects.hashCode(reference);
        result = 31 * result + java.lang.Long.hashCode(validUntilBlock);
        result = 31 * result + java.util.Objects.hashCode(envelope);
        result = 31 * result + java.util.Objects.hashCode(readWith);
        result = 31 * result + java.lang.Boolean.hashCode(readAgreed);
        result = 31 * result + java.util.Objects.hashCode(paidConfirmed);
        result = 31 * result + java.util.Objects.hashCode(acceptTokenKeyExposure);
        result = 31 * result + java.util.Objects.hashCode(secondAuditor);
        return result;
    }

    
    
    

}


