package uniffi.scaas_sdk;


public enum FfiConverterTypeAnonReceiveCall implements FfiConverterRustBuffer<AnonReceiveCall> {
    INSTANCE;

    @Override
    public AnonReceiveCall read(java.nio.ByteBuffer buf) {
        try {
            return AnonReceiveCall.values()[buf.getInt() - 1];
        } catch (java.lang.IndexOutOfBoundsException e) {
            throw new java.lang.RuntimeException("invalid enum value, something is very wrong!!", e);
        }
    }

    @Override
    public long allocationSize(AnonReceiveCall value) {
        return 4L;
    }

    @Override
    public void write(AnonReceiveCall value, java.nio.ByteBuffer buf) {
        buf.putInt(value.ordinal() + 1);
    }
}





