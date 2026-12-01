package uniffi.scaas_sdk;

/**
 * The profiles of one root (spec §10, §11). A `*_blocking` call cancelled by its token returns `Cancelled` while its
 * work goes on: one that commits (a delete, an import) may have completed; `list` tells which (wave-2 review D-4).
 */
public interface UserProfilesInterface {
    public java.util.concurrent.CompletableFuture<UserProfileInfo> create(java.lang.String name) ;
    public java.util.concurrent.CompletableFuture<UserProfile> createHidden(SecretBytes name, SecretBytes passphrase, KdfParams kdf) ;
    public java.util.concurrent.CompletableFuture<java.lang.Void> deleteLocked(java.lang.String id, ConfirmDeleteProfile confirm, ConfirmDeleteUnreadable unreadable) ;
    
    /**
     * The events since the last call (no id, no name): `ProfileIndexMismatch`, `ProfileRollback`, `ProfileDamaged`,
     * `ProfileKeychainStale` (review E-8: a list call, not a subscription).
     */public java.util.List<Event> events();
    public java.util.concurrent.CompletableFuture<java.util.List<HiddenMatch>> hiddenMatches(SecretBytes name, SecretBytes passphrase) ;
    public java.util.concurrent.CompletableFuture<UserProfileInfo> _import(ImportReview review, ImportChoices choices, SecretBytes profilePassphrase, java.lang.String name) ;
    public java.util.concurrent.CompletableFuture<ImportReview> importPreview(ImportSource source, SecretBytes exportPassphrase) ;
    public java.util.concurrent.CompletableFuture<java.util.List<UserProfileInfo>> list() ;
    public java.util.concurrent.CompletableFuture<UserProfile> open(java.lang.String id, ProfileUnlock unlock) ;
    public java.util.concurrent.CompletableFuture<UserProfile> openHidden(SecretBytes name, SecretBytes passphrase) ;
    public java.util.concurrent.CompletableFuture<UserProfile> openHiddenMatch(SecretBytes name, SecretBytes passphrase, HiddenMatch choice) ;
    public java.util.concurrent.CompletableFuture<java.lang.Void> purgeTombstones(ConfirmPurgeTombstones confirm) ;
    public java.util.concurrent.CompletableFuture<java.lang.Void> rebuildIndex(ConfirmRebuildIndex confirm) ;
    
}

