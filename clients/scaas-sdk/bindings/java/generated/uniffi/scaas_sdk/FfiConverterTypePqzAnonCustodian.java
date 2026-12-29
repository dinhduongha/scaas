package uniffi.scaas_sdk;


public enum FfiConverterTypePqzAnonCustodian implements FfiConverterRustBuffer<PqzAnonCustodian> {
    INSTANCE;

    @Override
    public PqzAnonCustodian read(java.nio.ByteBuffer buf) {
        try {
            return PqzAnonCustodian.values()[buf.getInt() - 1];
        } catch (java.lang.IndexOutOfBoundsException e) {
            throw new java.lang.RuntimeException("invalid enum value, something is very wrong!!", e);
        }
    }

    @Override
    public long allocationSize(PqzAnonCustodian value) {
        return 4L;
    }

    @Override
    public void write(PqzAnonCustodian value, java.nio.ByteBuffer buf) {
        buf.putInt(value.ordinal() + 1);
    }
}





