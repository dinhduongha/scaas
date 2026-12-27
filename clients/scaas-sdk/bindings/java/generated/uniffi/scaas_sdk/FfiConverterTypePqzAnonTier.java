package uniffi.scaas_sdk;


public enum FfiConverterTypePqzAnonTier implements FfiConverterRustBuffer<PqzAnonTier> {
    INSTANCE;

    @Override
    public PqzAnonTier read(java.nio.ByteBuffer buf) {
        try {
            return PqzAnonTier.values()[buf.getInt() - 1];
        } catch (java.lang.IndexOutOfBoundsException e) {
            throw new java.lang.RuntimeException("invalid enum value, something is very wrong!!", e);
        }
    }

    @Override
    public long allocationSize(PqzAnonTier value) {
        return 4L;
    }

    @Override
    public void write(PqzAnonTier value, java.nio.ByteBuffer buf) {
        buf.putInt(value.ordinal() + 1);
    }
}





