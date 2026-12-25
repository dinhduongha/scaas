package uniffi.scaas_sdk;


public enum FfiConverterTypeInvoiceSignature implements FfiConverterRustBuffer<InvoiceSignature> {
    INSTANCE;

    @Override
    public InvoiceSignature read(java.nio.ByteBuffer buf) {
        try {
            return InvoiceSignature.values()[buf.getInt() - 1];
        } catch (java.lang.IndexOutOfBoundsException e) {
            throw new java.lang.RuntimeException("invalid enum value, something is very wrong!!", e);
        }
    }

    @Override
    public long allocationSize(InvoiceSignature value) {
        return 4L;
    }

    @Override
    public void write(InvoiceSignature value, java.nio.ByteBuffer buf) {
        buf.putInt(value.ordinal() + 1);
    }
}





