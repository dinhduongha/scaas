package uniffi.scaas_sdk;


public enum FfiConverterTypePqzTaxSeal implements FfiConverterRustBuffer<PqzTaxSeal> {
    INSTANCE;

    @Override
    public PqzTaxSeal read(java.nio.ByteBuffer buf) {
        try {
            return PqzTaxSeal.values()[buf.getInt() - 1];
        } catch (java.lang.IndexOutOfBoundsException e) {
            throw new java.lang.RuntimeException("invalid enum value, something is very wrong!!", e);
        }
    }

    @Override
    public long allocationSize(PqzTaxSeal value) {
        return 4L;
    }

    @Override
    public void write(PqzTaxSeal value, java.nio.ByteBuffer buf) {
        buf.putInt(value.ordinal() + 1);
    }
}





