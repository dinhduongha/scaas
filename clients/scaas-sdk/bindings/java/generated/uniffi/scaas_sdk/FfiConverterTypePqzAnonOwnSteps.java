package uniffi.scaas_sdk;


public enum FfiConverterTypePqzAnonOwnSteps implements FfiConverterRustBuffer<PqzAnonOwnSteps> {
    INSTANCE;

    @Override
    public PqzAnonOwnSteps read(java.nio.ByteBuffer buf) {
        try {
            return PqzAnonOwnSteps.values()[buf.getInt() - 1];
        } catch (java.lang.IndexOutOfBoundsException e) {
            throw new java.lang.RuntimeException("invalid enum value, something is very wrong!!", e);
        }
    }

    @Override
    public long allocationSize(PqzAnonOwnSteps value) {
        return 4L;
    }

    @Override
    public void write(PqzAnonOwnSteps value, java.nio.ByteBuffer buf) {
        buf.putInt(value.ordinal() + 1);
    }
}





