package uniffi.scaas_sdk;


public enum FfiConverterTypeScopedKeyStage implements FfiConverterRustBuffer<ScopedKeyStage> {
    INSTANCE;

    @Override
    public ScopedKeyStage read(java.nio.ByteBuffer buf) {
        try {
            return ScopedKeyStage.values()[buf.getInt() - 1];
        } catch (java.lang.IndexOutOfBoundsException e) {
            throw new java.lang.RuntimeException("invalid enum value, something is very wrong!!", e);
        }
    }

    @Override
    public long allocationSize(ScopedKeyStage value) {
        return 4L;
    }

    @Override
    public void write(ScopedKeyStage value, java.nio.ByteBuffer buf) {
        buf.putInt(value.ordinal() + 1);
    }
}




