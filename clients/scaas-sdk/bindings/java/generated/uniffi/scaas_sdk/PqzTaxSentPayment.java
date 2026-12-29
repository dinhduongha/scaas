package uniffi.scaas_sdk;

/**
 * One taxed payment the holder made, as its record and its key say. The holder's key vouches for `send_counter` and
 * `balance_left` alone. The parties, `tax_class`, `pay_id` and `amounts` are as good as the nodes that answered: the memo has no
 * tag of its own, so a node that lies can show others. Where they decide something, read by the agreement of nodes (the chain
 * profile's majority option).
 */
public class PqzTaxSentPayment {
    private long sendCounter;
    private java.lang.String entryRef;
    private byte taxClass;
    private java.lang.String payee;
    private java.lang.String taxAccount;
    /**
     * `None`: no hidden fee
     */
    private java.lang.String feePayee;
    private java.lang.String payId;
    /**
     * the balance the payment left, decimal, in shielded units
     */
    private java.lang.String balanceLeft;
    /**
     * `None`: the token keeps no memo, or this one does not name the payment's parties
     */
    private PqzTaxSentAmounts amounts;
    private TaxSentReference reference;

    public PqzTaxSentPayment(
        long sendCounter, 
        java.lang.String entryRef, 
        byte taxClass, 
        java.lang.String payee, 
        java.lang.String taxAccount, 
        java.lang.String feePayee, 
        java.lang.String payId, 
        java.lang.String balanceLeft, 
        PqzTaxSentAmounts amounts, 
        TaxSentReference reference
    ) {
        
        this.sendCounter = sendCounter;
        
        this.entryRef = entryRef;
        
        this.taxClass = taxClass;
        
        this.payee = payee;
        
        this.taxAccount = taxAccount;
        
        this.feePayee = feePayee;
        
        this.payId = payId;
        
        this.balanceLeft = balanceLeft;
        
        this.amounts = amounts;
        
        this.reference = reference;
    }
    
    public long sendCounter() {
        return this.sendCounter;
    }
    
    public java.lang.String entryRef() {
        return this.entryRef;
    }
    
    public byte taxClass() {
        return this.taxClass;
    }
    
    public java.lang.String payee() {
        return this.payee;
    }
    
    public java.lang.String taxAccount() {
        return this.taxAccount;
    }
    
    public java.lang.String feePayee() {
        return this.feePayee;
    }
    
    public java.lang.String payId() {
        return this.payId;
    }
    
    public java.lang.String balanceLeft() {
        return this.balanceLeft;
    }
    
    public PqzTaxSentAmounts amounts() {
        return this.amounts;
    }
    
    public TaxSentReference reference() {
        return this.reference;
    }
    public void setSendCounter(long sendCounter) {
        this.sendCounter = sendCounter;
    }
    public void setEntryRef(java.lang.String entryRef) {
        this.entryRef = entryRef;
    }
    public void setTaxClass(byte taxClass) {
        this.taxClass = taxClass;
    }
    public void setPayee(java.lang.String payee) {
        this.payee = payee;
    }
    public void setTaxAccount(java.lang.String taxAccount) {
        this.taxAccount = taxAccount;
    }
    public void setFeePayee(java.lang.String feePayee) {
        this.feePayee = feePayee;
    }
    public void setPayId(java.lang.String payId) {
        this.payId = payId;
    }
    public void setBalanceLeft(java.lang.String balanceLeft) {
        this.balanceLeft = balanceLeft;
    }
    public void setAmounts(PqzTaxSentAmounts amounts) {
        this.amounts = amounts;
    }
    public void setReference(TaxSentReference reference) {
        this.reference = reference;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof PqzTaxSentPayment) {
            PqzTaxSentPayment t = (PqzTaxSentPayment) other;
            return (
              sendCounter == t.sendCounter && 
              
              java.util.Objects.equals(entryRef, t.entryRef) && 
              
              taxClass == t.taxClass && 
              
              java.util.Objects.equals(payee, t.payee) && 
              
              java.util.Objects.equals(taxAccount, t.taxAccount) && 
              
              java.util.Objects.equals(feePayee, t.feePayee) && 
              
              java.util.Objects.equals(payId, t.payId) && 
              
              java.util.Objects.equals(balanceLeft, t.balanceLeft) && 
              
              java.util.Objects.equals(amounts, t.amounts) && 
              
              java.util.Objects.equals(reference, t.reference)
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.lang.Long.hashCode(sendCounter);
        result = 31 * result + java.util.Objects.hashCode(entryRef);
        result = 31 * result + java.lang.Byte.hashCode(taxClass);
        result = 31 * result + java.util.Objects.hashCode(payee);
        result = 31 * result + java.util.Objects.hashCode(taxAccount);
        result = 31 * result + java.util.Objects.hashCode(feePayee);
        result = 31 * result + java.util.Objects.hashCode(payId);
        result = 31 * result + java.util.Objects.hashCode(balanceLeft);
        result = 31 * result + java.util.Objects.hashCode(amounts);
        result = 31 * result + java.util.Objects.hashCode(reference);
        return result;
    }

    
    
    

}


