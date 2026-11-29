package uniffi.scaas_sdk;

/**
 * The app's keychain (spec §11; `scaas-profile`'s `ProfileKeychain`): the store's anchors, the `protected` marker and the
 * platform key's item, small items named `scaas.profile.<id>.<what>`. Synchronous in both surfaces (the store calls it on a
 * blocking thread); `remove` is the item's delete (a C++ keyword). Any error, a foreign exception too, is the store's
 * `VaultIo`.
 */
public interface ProfileKeychain {
    public byte[] get(java.lang.String name) throws StoreException;
    public void put(java.lang.String name, byte[] bytes) throws StoreException;
    public void remove(java.lang.String name) throws StoreException;
    
}

