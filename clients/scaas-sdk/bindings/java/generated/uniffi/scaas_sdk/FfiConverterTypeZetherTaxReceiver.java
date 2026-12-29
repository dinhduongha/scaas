package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherTaxReceiver implements FfiConverterRustBuffer<ZetherTaxReceiver> {
    INSTANCE;

    @Override
    public ZetherTaxReceiver read(java.nio.ByteBuffer buf) {
        try {
            return ZetherTaxReceiver.values()[buf.getInt() - 1];
        } catch (java.lang.IndexOutOfBoundsException e) {
            throw new java.lang.RuntimeException("invalid enum value, something is very wrong!!", e);
        }
    }

    @Override
    public long allocationSize(ZetherTaxReceiver value) {
        return 4L;
    }

    @Override
    public void write(ZetherTaxReceiver value, java.nio.ByteBuffer buf) {
        buf.putInt(value.ordinal() + 1);
    }
}





