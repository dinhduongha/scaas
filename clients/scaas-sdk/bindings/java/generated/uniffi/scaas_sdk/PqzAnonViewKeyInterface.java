package uniffi.scaas_sdk;

/**
 * An imported view handle (opaque, of this process).
 */
public interface PqzAnonViewKeyInterface {
    public PqzAnonViewScope scope();
    
    /**
     * What the import shows, the `check` to compare with the exporting device among it.
     */public PqzAnonViewImport shown();
    
}

