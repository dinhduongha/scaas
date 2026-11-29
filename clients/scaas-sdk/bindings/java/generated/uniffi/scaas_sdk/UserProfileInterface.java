package uniffi.scaas_sdk;

/**
 * An open profile (spec §11): its `Sdk`, its settings, its lock.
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

