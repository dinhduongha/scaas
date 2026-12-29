package uniffi.scaas_sdk;


public enum FfiConverterTypePublicWrapWarning implements FfiConverterRustBuffer<PublicWrapWarning> {
    INSTANCE;

    @Override
    public PublicWrapWarning read(java.nio.ByteBuffer buf) {
        try {
            return PublicWrapWarning.values()[buf.getInt() - 1];
        } catch (java.lang.IndexOutOfBoundsException e) {
            throw new java.lang.RuntimeException("invalid enum value, something is very wrong!!", e);
        }
    }

    @Override
    public long allocationSize(PublicWrapWarning value) {
        return 4L;
    }

    @Override
    public void write(PublicWrapWarning value, java.nio.ByteBuffer buf) {
        buf.putInt(value.ordinal() + 1);
    }
}





