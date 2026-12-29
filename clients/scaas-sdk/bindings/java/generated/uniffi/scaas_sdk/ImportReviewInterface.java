package uniffi.scaas_sdk;

/**
 * An opened export (spec §10.1): the store's review (its payload in memory only, wiped at drop) with the seed and account
 * counts of its keystore. No `Debug`.
 */
public interface ImportReviewInterface {
    
    /**
     * The accounts of its keystore.
     */public int accounts();
    
    /**
     * Whether the exported profile was hidden.
     */public boolean hidden();
    
    /**
     * The export's profile name, as a plain string of the foreign language (not wiped): for a hidden profile ([`Self::hidden`])
     * that is its hidden name, which every other entry takes as a `SecretBytes` handle (wave-2 review F-7; the Rust API has
     * the same shape); a caller drops it as soon as the user has seen it.
     */public java.lang.String name();
    
    /**
     * The seeds of its keystore.
     */public int seeds();
    
    /**
     * Every setting with its item id, the kept ones marked (credential references are never listed).
     */public java.util.List<ReviewItem> settings();
    
    /**
     * What the user is told before the import, by code.
     */public java.util.List<java.lang.String> warnings();
    
}

