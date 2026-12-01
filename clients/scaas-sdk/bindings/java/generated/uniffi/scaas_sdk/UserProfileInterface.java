package uniffi.scaas_sdk;

/**
 * An open profile (spec §11): its `Sdk`, its settings, its lock. Call `lock` when done with it: a profile object a
 * garbage-collected language drops without it keeps the instance lock until its last handle is collected, so a re-open
 * is `ProfileInUse` meanwhile (wave-2 review D-4). `sdk`: a second call returns the same `Sdk`, opened with the first
 * call's config; a later call's config, its limits too, is not read (lock and open the profile again to change them;
 * review B-7). A `*_blocking` call cancelled by its token returns `Cancelled` while its work goes on: one that commits (a
 * passphrase set or changed, a hide, a show, a rename, a delete, settings written) may have completed; `list`, or an
 * `open` with each passphrase, tells which (review D-4).
 */
public interface UserProfileInterface {
    public java.util.concurrent.CompletableFuture<java.lang.Void> acceptRollback(ProfilePart part, java.lang.String name) ;
    public java.util.concurrent.CompletableFuture<java.lang.Void> changePassphrase(SecretBytes old, SecretBytes _new, KdfParams kdf) ;
    public java.util.concurrent.CompletableFuture<java.lang.Void> delete(ConfirmDeleteProfile confirm, ConfirmDeleteUnbacked unbacked) ;
    public java.util.concurrent.CompletableFuture<DeletePreview> deletePreview() ;
    public java.util.concurrent.CompletableFuture<java.lang.Void> disablePlatformUnlock() ;
    public java.util.concurrent.CompletableFuture<java.lang.Void> enablePlatformUnlock(SecretBytes passphrase, KeyPolicy policy) ;
    public java.util.concurrent.CompletableFuture<java.lang.Void> export(ConfirmExportProfile confirm, SecretBytes profilePassphrase, SecretBytes exportPassphrase, KdfParams kdf, ExportTarget target) ;
    public java.util.concurrent.CompletableFuture<java.lang.Void> hide(SecretBytes passphrase) ;
    public java.util.concurrent.CompletableFuture<java.util.List<java.lang.String>> lock() ;
    public java.util.concurrent.CompletableFuture<MigratedSeeds> migratedSeeds() ;
    public java.util.concurrent.CompletableFuture<java.lang.Void> rename(SecretBytes name, SecretBytes passphrase) ;
    public java.util.concurrent.CompletableFuture<Sdk> sdk(ProfileSdkConfig config) ;
    public java.util.concurrent.CompletableFuture<java.lang.Void> setPassphrase(SecretBytes passphrase, KdfParams kdf, byte[] keepSettings, ConfirmMigratedSeeds migrated) ;
    public java.util.concurrent.CompletableFuture<java.lang.Void> setSettings(ProfileSettings settings, SecretBytes passphrase) ;
    public java.util.concurrent.CompletableFuture<ProfileSettings> settings() ;
    public java.util.concurrent.CompletableFuture<java.lang.Void> show() ;
    
}

