package uniffi.scaas_sdk;

/**
 * `zether_anon_withdraw_hidden`: a hidden amount of a note to a recipient's Zether account.
 */
public class ZetherAnonWithdrawHidden {
    private ZetherAnonScanRequest scan;
    private ZetherAnonNoteRef note;
    /**
     * as [`ZetherAnonWithdraw::position`]
     */
    private long position;
    /**
     * the recipient's Zether UA and its key, both from the recipient (ZAP-0056): neither is looked up
     */
    private java.lang.String recipient;
    /**
     * `Y_rcpt`, `0x` + 256 hex
     */
    private java.lang.String yRcpt;
    private java.lang.String amount;
    private java.util.List<ZetherAnonRelayer> relayers;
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
     * the auditor's copy; absent, the token's mode decides
     */
    private ZetherAuditorChoice auditor;
    private AnonPayee payee;
    private AnonPayeeTerms confirmed;
    private java.lang.String change;
    private long validBlocks;
    /**
     * a second auditor for this payment alone ([`ZetherSecondAuditor`]; `None`: none, and the SDK never proposes one), reviewed first
     * by [`super::Confidential::zether_anon_withdraw_hidden_second_auditor_review`]
     */
    private ZetherSecondAuditor secondAuditor;

    public ZetherAnonWithdrawHidden(
        ZetherAnonScanRequest scan, 
        ZetherAnonNoteRef note, 
        long position, 
        java.lang.String recipient, 
        java.lang.String yRcpt, 
        java.lang.String amount, 
        java.util.List<ZetherAnonRelayer> relayers, 
        java.lang.String ownAccount, 
        ConfirmPayerLink ownLink, 
        ZetherAuditorChoice auditor, 
        AnonPayee payee, 
        AnonPayeeTerms confirmed, 
        java.lang.String change, 
        long validBlocks, 
        ZetherSecondAuditor secondAuditor
    ) {
        
        this.scan = scan;
        
        this.note = note;
        
        this.position = position;
        
        this.recipient = recipient;
        
        this.yRcpt = yRcpt;
        
        this.amount = amount;
        
        this.relayers = relayers;
        
        this.ownAccount = ownAccount;
        
        this.ownLink = ownLink;
        
        this.auditor = auditor;
        
        this.payee = payee;
        
        this.confirmed = confirmed;
        
        this.change = change;
        
        this.validBlocks = validBlocks;
        
        this.secondAuditor = secondAuditor;
    }
    
    public ZetherAnonScanRequest scan() {
        return this.scan;
    }
    
    public ZetherAnonNoteRef note() {
        return this.note;
    }
    
    public long position() {
        return this.position;
    }
    
    public java.lang.String recipient() {
        return this.recipient;
    }
    
    public java.lang.String yRcpt() {
        return this.yRcpt;
    }
    
    public java.lang.String amount() {
        return this.amount;
    }
    
    public java.util.List<ZetherAnonRelayer> relayers() {
        return this.relayers;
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
    
    public AnonPayee payee() {
        return this.payee;
    }
    
    public AnonPayeeTerms confirmed() {
        return this.confirmed;
    }
    
    public java.lang.String change() {
        return this.change;
    }
    
    public long validBlocks() {
        return this.validBlocks;
    }
    
    public ZetherSecondAuditor secondAuditor() {
        return this.secondAuditor;
    }
    public void setScan(ZetherAnonScanRequest scan) {
        this.scan = scan;
    }
    public void setNote(ZetherAnonNoteRef note) {
        this.note = note;
    }
    public void setPosition(long position) {
        this.position = position;
    }
    public void setRecipient(java.lang.String recipient) {
        this.recipient = recipient;
    }
    public void setYRcpt(java.lang.String yRcpt) {
        this.yRcpt = yRcpt;
    }
    public void setAmount(java.lang.String amount) {
        this.amount = amount;
    }
    public void setRelayers(java.util.List<ZetherAnonRelayer> relayers) {
        this.relayers = relayers;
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
    public void setPayee(AnonPayee payee) {
        this.payee = payee;
    }
    public void setConfirmed(AnonPayeeTerms confirmed) {
        this.confirmed = confirmed;
    }
    public void setChange(java.lang.String change) {
        this.change = change;
    }
    public void setValidBlocks(long validBlocks) {
        this.validBlocks = validBlocks;
    }
    public void setSecondAuditor(ZetherSecondAuditor secondAuditor) {
        this.secondAuditor = secondAuditor;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof ZetherAnonWithdrawHidden) {
            ZetherAnonWithdrawHidden t = (ZetherAnonWithdrawHidden) other;
            return (
              java.util.Objects.equals(scan, t.scan) && 
              
              java.util.Objects.equals(note, t.note) && 
              
              position == t.position && 
              
              java.util.Objects.equals(recipient, t.recipient) && 
              
              java.util.Objects.equals(yRcpt, t.yRcpt) && 
              
              java.util.Objects.equals(amount, t.amount) && 
              
              java.util.Objects.equals(relayers, t.relayers) && 
              
              java.util.Objects.equals(ownAccount, t.ownAccount) && 
              
              java.util.Objects.equals(ownLink, t.ownLink) && 
              
              java.util.Objects.equals(auditor, t.auditor) && 
              
              java.util.Objects.equals(payee, t.payee) && 
              
              java.util.Objects.equals(confirmed, t.confirmed) && 
              
              java.util.Objects.equals(change, t.change) && 
              
              validBlocks == t.validBlocks && 
              
              java.util.Objects.equals(secondAuditor, t.secondAuditor)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(scan);
        result = 31 * result + java.util.Objects.hashCode(note);
        result = 31 * result + java.lang.Long.hashCode(position);
        result = 31 * result + java.util.Objects.hashCode(recipient);
        result = 31 * result + java.util.Objects.hashCode(yRcpt);
        result = 31 * result + java.util.Objects.hashCode(amount);
        result = 31 * result + java.util.Objects.hashCode(relayers);
        result = 31 * result + java.util.Objects.hashCode(ownAccount);
        result = 31 * result + java.util.Objects.hashCode(ownLink);
        result = 31 * result + java.util.Objects.hashCode(auditor);
        result = 31 * result + java.util.Objects.hashCode(payee);
        result = 31 * result + java.util.Objects.hashCode(confirmed);
        result = 31 * result + java.util.Objects.hashCode(change);
        result = 31 * result + java.lang.Long.hashCode(validBlocks);
        result = 31 * result + java.util.Objects.hashCode(secondAuditor);
        return result;
    }

    
    
    

}


