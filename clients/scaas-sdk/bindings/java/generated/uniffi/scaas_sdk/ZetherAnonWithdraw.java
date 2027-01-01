package uniffi.scaas_sdk;

/**
 * `zether_anon_withdraw`: a public amount of a note to a recipient, the rest its change.
 */
public class ZetherAnonWithdraw {
    /**
     * the pool, the UA whose note it is and how it is scanned
     */
    private ZetherAnonScanRequest scan;
    private ZetherAnonNoteRef note;
    /**
     * the live note's position as the note list showed it: once a spend moved the note on, the same request is `Argument`, never
     * a second payment from its change (ZAP-0060)
     */
    private long position;
    private ZetherAnonLeg leg;
    /**
     * `0x` + 64 hex
     */
    private java.lang.String recipient;
    private java.lang.String amount;
    /**
     * the gateways the person confirmed, each with its payee and its fee: the first is the one this build is for, a later
     * attempt for another of them at that fee needs no new confirmation (ZAP-0059)
     */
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
     * under `CREATOR`: whom the change pays; none: the wallet itself
     */
    private AnonPayee payee;
    private AnonPayeeTerms confirmed;
    /**
     * the amount that payee receives, when the person chose it (ZAP-0059's chosen change)
     */
    private java.lang.String change;
    /**
     * one of the chain's offsets of `validUntilBlock` from the head's block (ZAP-0052)
     */
    private long validBlocks;
    /**
     * always absent: no form of this call has a second auditor, and one that is asked for is `SecondAuditorFormUnsupported`, before
     * anything is read (SAU-0070)
     */
    private java.lang.String secondAuditor;

    public ZetherAnonWithdraw(
        ZetherAnonScanRequest scan, 
        ZetherAnonNoteRef note, 
        long position, 
        ZetherAnonLeg leg, 
        java.lang.String recipient, 
        java.lang.String amount, 
        java.util.List<ZetherAnonRelayer> relayers, 
        java.lang.String ownAccount, 
        ConfirmPayerLink ownLink, 
        AnonPayee payee, 
        AnonPayeeTerms confirmed, 
        java.lang.String change, 
        long validBlocks, 
        java.lang.String secondAuditor
    ) {
        
        this.scan = scan;
        
        this.note = note;
        
        this.position = position;
        
        this.leg = leg;
        
        this.recipient = recipient;
        
        this.amount = amount;
        
        this.relayers = relayers;
        
        this.ownAccount = ownAccount;
        
        this.ownLink = ownLink;
        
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
    
    public ZetherAnonLeg leg() {
        return this.leg;
    }
    
    public java.lang.String recipient() {
        return this.recipient;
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
    
    public java.lang.String secondAuditor() {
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
    public void setLeg(ZetherAnonLeg leg) {
        this.leg = leg;
    }
    public void setRecipient(java.lang.String recipient) {
        this.recipient = recipient;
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
    public void setSecondAuditor(java.lang.String secondAuditor) {
        this.secondAuditor = secondAuditor;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof ZetherAnonWithdraw) {
            ZetherAnonWithdraw t = (ZetherAnonWithdraw) other;
            return (
              java.util.Objects.equals(scan, t.scan) && 
              
              java.util.Objects.equals(note, t.note) && 
              
              position == t.position && 
              
              java.util.Objects.equals(leg, t.leg) && 
              
              java.util.Objects.equals(recipient, t.recipient) && 
              
              java.util.Objects.equals(amount, t.amount) && 
              
              java.util.Objects.equals(relayers, t.relayers) && 
              
              java.util.Objects.equals(ownAccount, t.ownAccount) && 
              
              java.util.Objects.equals(ownLink, t.ownLink) && 
              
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
        result = 31 * result + java.util.Objects.hashCode(leg);
        result = 31 * result + java.util.Objects.hashCode(recipient);
        result = 31 * result + java.util.Objects.hashCode(amount);
        result = 31 * result + java.util.Objects.hashCode(relayers);
        result = 31 * result + java.util.Objects.hashCode(ownAccount);
        result = 31 * result + java.util.Objects.hashCode(ownLink);
        result = 31 * result + java.util.Objects.hashCode(payee);
        result = 31 * result + java.util.Objects.hashCode(confirmed);
        result = 31 * result + java.util.Objects.hashCode(change);
        result = 31 * result + java.lang.Long.hashCode(validBlocks);
        result = 31 * result + java.util.Objects.hashCode(secondAuditor);
        return result;
    }

    
    
    

}


