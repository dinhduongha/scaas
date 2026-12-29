package uniffi.scaas_sdk;

/**
 * A taxed payment prepared and shown, nothing of it proved (opaque, of this process). It serves one [`Confidential::pqz_anon_tax_pay`].
 */
public interface PqzAnonTaxReviewInterface {
    
    /**
     * Every value of the operation, its warnings among them (`warning.…`), for the one confirmation.
     */public java.util.List<ReviewField> fields();
    
    /**
     * Whether the payment shows, or may show, which deposit paid: that is confirmed on its own.
     */public boolean oneDeposit();
    
}

