package uniffi.scaas_sdk;

/**
 * A link found and shown, nothing of it proved (opaque, of this process).
 */
public interface PqzAnonLinkReviewInterface {
    
    /**
     * What the item is and what handing it over shows, for the confirmation before the proof.
     */public java.util.List<ReviewField> fields();
    
    /**
     * The new proof, as an export of one item for `pqz_anon_audit_import`; sent nowhere.
     */public java.util.concurrent.CompletableFuture<byte[]> prove() ;
    
}

