package uniffi.scaas_sdk;

/**
 * A registration built and not signed (ZAP-0077): opaque, in memory only; dropped by its caller, it is gone.
 */
public interface UnsignedRegistrationInterface {
    public java.lang.String chain();
    
    /**
     * The payment KEM families (1, 2) asked for that the registry does not list.
     */public byte[] familiesLeftOut();
    public java.lang.String ua();
    public java.util.List<UnsignedWrite> writes();
    
}

