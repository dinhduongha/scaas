package uniffi.scaas_sdk;


public enum FfiConverterTypePqzTaxRole implements FfiConverterRustBuffer<PqzTaxRole> {
    INSTANCE;

    @Override
    public PqzTaxRole read(java.nio.ByteBuffer buf) {
        try {
            return PqzTaxRole.values()[buf.getInt() - 1];
        } catch (java.lang.IndexOutOfBoundsException e) {
            throw new java.lang.RuntimeException("invalid enum value, something is very wrong!!", e);
        }
    }

    @Override
    public long allocationSize(PqzTaxRole value) {
        return 4L;
    }

    @Override
    public void write(PqzTaxRole value, java.nio.ByteBuffer buf) {
        buf.putInt(value.ordinal() + 1);
    }
}





