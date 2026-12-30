package uniffi.scaas_sdk;

/**
 * An invoice as its carrier says it.
 */
public class CarriedInvoice {
    private IssuedInvoice invoice;
    private InvoiceSignature signature;
    /**
     * it came as a chat's payment request. The chat's sender is not the invoice's signer
     */
    private boolean fromChat;

    public CarriedInvoice(
        IssuedInvoice invoice, 
        InvoiceSignature signature, 
        boolean fromChat
    ) {
        
        this.invoice = invoice;
        
        this.signature = signature;
        
        this.fromChat = fromChat;
    }
    
    public IssuedInvoice invoice() {
        return this.invoice;
    }
    
    public InvoiceSignature signature() {
        return this.signature;
    }
    
    public boolean fromChat() {
        return this.fromChat;
    }
    public void setInvoice(IssuedInvoice invoice) {
        this.invoice = invoice;
    }
    public void setSignature(InvoiceSignature signature) {
        this.signature = signature;
    }
    public void setFromChat(boolean fromChat) {
        this.fromChat = fromChat;
    }

    

    
    @Override
    public boolean equals(java.lang.Object other) {
        if (other instanceof CarriedInvoice) {
            CarriedInvoice t = (CarriedInvoice) other;
            return (
              java.util.Objects.equals(invoice, t.invoice) && 
              
              java.util.Objects.equals(signature, t.signature) && 
              
              fromChat == t.fromChat
              
            );
        };
        return false;
    }
    @Override
    public int hashCode() {
        int result = 17;
        result = 31 * result + java.util.Objects.hashCode(invoice);
        result = 31 * result + java.util.Objects.hashCode(signature);
        result = 31 * result + java.lang.Boolean.hashCode(fromChat);
        return result;
    }

    
    
    

}


