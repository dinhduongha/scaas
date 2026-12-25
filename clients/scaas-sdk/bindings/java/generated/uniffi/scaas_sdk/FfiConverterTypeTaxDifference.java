package uniffi.scaas_sdk;


public enum FfiConverterTypeTaxDifference implements FfiConverterRustBuffer<TaxDifference> {
    INSTANCE;

    @Override
    public TaxDifference read(java.nio.ByteBuffer buf) {
        try {
            return TaxDifference.values()[buf.getInt() - 1];
        } catch (java.lang.IndexOutOfBoundsException e) {
            throw new java.lang.RuntimeException("invalid enum value, something is very wrong!!", e);
        }
    }

    @Override
    public long allocationSize(TaxDifference value) {
        return 4L;
    }

    @Override
    public void write(TaxDifference value, java.nio.ByteBuffer buf) {
        buf.putInt(value.ordinal() + 1);
    }
}





