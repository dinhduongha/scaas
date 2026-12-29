package uniffi.scaas_sdk;


public enum FfiConverterTypePqzAnonOwedExit implements FfiConverterRustBuffer<PqzAnonOwedExit> {
    INSTANCE;

    @Override
    public PqzAnonOwedExit read(java.nio.ByteBuffer buf) {
        try {
            return PqzAnonOwedExit.values()[buf.getInt() - 1];
        } catch (java.lang.IndexOutOfBoundsException e) {
            throw new java.lang.RuntimeException("invalid enum value, something is very wrong!!", e);
        }
    }

    @Override
    public long allocationSize(PqzAnonOwedExit value) {
        return 4L;
    }

    @Override
    public void write(PqzAnonOwedExit value, java.nio.ByteBuffer buf) {
        buf.putInt(value.ordinal() + 1);
    }
}





