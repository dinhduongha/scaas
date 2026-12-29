package uniffi.scaas_sdk;


public enum FfiConverterTypeTaxFitOffer implements FfiConverterRustBuffer<TaxFitOffer> {
    INSTANCE;

    @Override
    public TaxFitOffer read(java.nio.ByteBuffer buf) {
        try {
            return TaxFitOffer.values()[buf.getInt() - 1];
        } catch (java.lang.IndexOutOfBoundsException e) {
            throw new java.lang.RuntimeException("invalid enum value, something is very wrong!!", e);
        }
    }

    @Override
    public long allocationSize(TaxFitOffer value) {
        return 4L;
    }

    @Override
    public void write(TaxFitOffer value, java.nio.ByteBuffer buf) {
        buf.putInt(value.ordinal() + 1);
    }
}





