package uniffi.scaas_sdk;

/**
 * `zether_anon_deposit_hidden`: a hidden amount of the wallet's Zether account into the pool.
 */
public class ZetherAnonDepositHidden {
    private java.lang.String seed;
    private int account;
    private java.lang.String chain;
    private java.lang.String token;
    private java.lang.String amount;
    private AnonPayee payee;
    private AnonPayeeTerms confirmed;
    private long validUntilBlock;
    private boolean dummy;
    /**
     * the gateway the person confirmed, with its payee and its fee; none beside `own_account` alone
     */
    private ZetherAnonRelayer relayer;
    /**
     * the user's own native account sends it in place of a gateway, by its address (ZAP-0059 "The own account"): with no relayer
     * and no fee, no gateway asked. Never a default; `Argument` beside a relayer
     */
    private java.lang.String ownAccount;
    /**
     * that account as the person was shown it beside what the chain ties to it, asked before anything is opened or proved
     */
    private ConfirmPayerLink ownLink;
    /**
     * the nested transfer's auditor copy; absent, the token's mode decides
     */
    private ZetherAuditorChoice auditor;
    /**
     * the BSGS bits of the balance the proof needs, as `zether_transfer`'s
     */
    private java.lang.Integer tableBits;
    private java.lang.Integer boundBits;
    /**
     * always absent: no form of this call has a second auditor, and one that is asked for is `SecondAuditorFormUnsupported`, before
     * anything is read (SAU-0070)
     */
    private java.lang.String secondAuditor;

    public ZetherAnonDepositHidden(
        java.lang.String seed, 
        int account, 
        java.lang.String chain, 
        java.lang.String token, 
        java.lang.String amount, 
        AnonPayee payee, 
        AnonPayeeTerms confirmed, 
        long validUntilBlock, 
        boolean dummy, 
        ZetherAnonRelayer relayer, 
        java.lang.String ownAccount, 
        ConfirmPayerLink ownLink, 
        ZetherAuditorChoice auditor, 
        java.lang.Integer tableBits, 
        java.lang.Integer boundBits, 
        java.lang.String secondAuditor
    ) {
        
        this.seed = seed;
        
        this.account = account;
        
        this.chain = chain;
        
        this.token = token;
        
        this.amount = amount;
        
        this.payee = payee;
        
        this.confirmed = confirmed;
        
        this.validUntilBlock = validUntilBlock;
        
        this.dummy = dummy;
        
        this.relayer = relayer;
        
        this.ownAccount = ownAccount;
        
        this.ownLink = ownLink;
        
        this.auditor = auditor;
        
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
    
    public java.lang.String amount() {
        return this.amount;
    }
    
    public AnonPayee payee() {
        return this.payee;
    }
    
    public AnonPayeeTerms confirmed() {
        return this.confirmed;
    }
    
    public long validUntilBlock() {
        return this.validUntilBlock;
    }
    
    public boolean dummy() {
        return this.dummy;
    }
    
    public ZetherAnonRelayer relayer() {
        return this.relayer;
    }
    
    public java.lang.String ownAccount() {
        return this.ownAccount;
    }
    
    public ConfirmPayerLink ownLink() {
        return this.ownLink;
    }
    
    public ZetherAuditorChoice auditor() {
        return this.auditor;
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
    public void setAmount(java.lang.String amount) {
        this.amount = amount;
    }
    public void setPayee(AnonPayee payee) {
        this.payee = payee;
    }
    public void setConfirmed(AnonPayeeTerms confirmed) {
        this.confirmed = confirmed;
    }
    public void setValidUntilBlock(long validUntilBlock) {
        this.validUntilBlock = validUntilBlock;
    }
    public void setDummy(boolean dummy) {
        this.dummy = dummy;
    }
    public void setRelayer(ZetherAnonRelayer relayer) {
        this.relayer = relayer;
    }
    public void setOwnAccount(java.lang.String ownAccount) {
        this.ownAccount = ownAccount;
    }
    public void setOwnLink(ConfirmPayerLink ownLink) {
        this.ownLink = ownLink;
    }
    public void setAuditor(ZetherAuditorChoice auditor) {
        this.auditor = auditor;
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
        if (other instanceof ZetherAnonDepositHidden) {
            ZetherAnonDepositHidden t = (ZetherAnonDepositHidden) other;
            return (
              java.util.Objects.equals(seed, t.seed) && 
              
              account == t.account && 
              
              java.util.Objects.equals(chain, t.chain) && 
              
              java.util.Objects.equals(token, t.token) && 
              
              java.util.Objects.equals(amount, t.amount) && 
              
              java.util.Objects.equals(payee, t.payee) && 
              
              java.util.Objects.equals(confirmed, t.confirmed) && 
              
              validUntilBlock == t.validUntilBlock && 
              
              dummy == t.dummy && 
              
              java.util.Objects.equals(relayer, t.relayer) && 
              
              java.util.Objects.equals(ownAccount, t.ownAccount) && 
              
              java.util.Objects.equals(ownLink, t.ownLink) && 
              
              java.util.Objects.equals(auditor, t.auditor) && 
              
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
        result = 31 * result + java.util.Objects.hashCode(amount);
        result = 31 * result + java.util.Objects.hashCode(payee);
        result = 31 * result + java.util.Objects.hashCode(confirmed);
        result = 31 * result + java.lang.Long.hashCode(validUntilBlock);
        result = 31 * result + java.lang.Boolean.hashCode(dummy);
        result = 31 * result + java.util.Objects.hashCode(relayer);
        result = 31 * result + java.util.Objects.hashCode(ownAccount);
        result = 31 * result + java.util.Objects.hashCode(ownLink);
        result = 31 * result + java.util.Objects.hashCode(auditor);
        result = 31 * result + java.util.Objects.hashCode(tableBits);
        result = 31 * result + java.util.Objects.hashCode(boundBits);
        result = 31 * result + java.util.Objects.hashCode(secondAuditor);
        return result;
    }

    
    
    

}


