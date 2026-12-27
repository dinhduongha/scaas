package uniffi.scaas_sdk;


public enum FfiConverterTypePqzAnonOwes implements FfiConverterRustBuffer<PqzAnonOwes> {
    INSTANCE;

    @Override
    public PqzAnonOwes read(java.nio.ByteBuffer buf) {
        try {
            return PqzAnonOwes.values()[buf.getInt() - 1];
        } catch (java.lang.IndexOutOfBoundsException e) {
            throw new java.lang.RuntimeException("invalid enum value, something is very wrong!!", e);
        }
    }

    @Override
    public long allocationSize(PqzAnonOwes value) {
        return 4L;
    }

    @Override
    public void write(PqzAnonOwes value, java.nio.ByteBuffer buf) {
        buf.putInt(value.ordinal() + 1);
    }
}





