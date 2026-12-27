package uniffi.scaas_sdk;


public enum FfiConverterTypePqzAnonExit implements FfiConverterRustBuffer<PqzAnonExit> {
    INSTANCE;

    @Override
    public PqzAnonExit read(java.nio.ByteBuffer buf) {
        try {
            return PqzAnonExit.values()[buf.getInt() - 1];
        } catch (java.lang.IndexOutOfBoundsException e) {
            throw new java.lang.RuntimeException("invalid enum value, something is very wrong!!", e);
        }
    }

    @Override
    public long allocationSize(PqzAnonExit value) {
        return 4L;
    }

    @Override
    public void write(PqzAnonExit value, java.nio.ByteBuffer buf) {
        buf.putInt(value.ordinal() + 1);
    }
}





