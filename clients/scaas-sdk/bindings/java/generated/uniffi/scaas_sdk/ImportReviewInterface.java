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
     * The export's profile name.
     */public java.lang.String name();
    
    /**
     * The seeds of its keystore.
     */public int seeds();
    
    /**
     * Every setting with its item id, the kept ones marked (credential references are never listed).
     */public java.util.List<ReviewItem> settings();
    
}

