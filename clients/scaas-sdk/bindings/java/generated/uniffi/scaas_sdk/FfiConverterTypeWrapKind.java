package uniffi.scaas_sdk;


public enum FfiConverterTypeWrapKind implements FfiConverterRustBuffer<WrapKind> {
    INSTANCE;

    @Override
    public WrapKind read(java.nio.ByteBuffer buf) {
        try {
            return WrapKind.values()[buf.getInt() - 1];
        } catch (java.lang.IndexOutOfBoundsException e) {
            throw new java.lang.RuntimeException("invalid enum value, something is very wrong!!", e);
        }
    }

    @Override
    public long allocationSize(WrapKind value) {
        return 4L;
    }

    @Override
    public void write(WrapKind value, java.nio.ByteBuffer buf) {
        buf.putInt(value.ordinal() + 1);
    }
}





