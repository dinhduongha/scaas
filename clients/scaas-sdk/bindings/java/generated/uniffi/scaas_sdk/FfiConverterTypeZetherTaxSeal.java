package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherTaxSeal implements FfiConverterRustBuffer<ZetherTaxSeal> {
    INSTANCE;

    @Override
    public ZetherTaxSeal read(java.nio.ByteBuffer buf) {
        try {
            return ZetherTaxSeal.values()[buf.getInt() - 1];
        } catch (java.lang.IndexOutOfBoundsException e) {
            throw new java.lang.RuntimeException("invalid enum value, something is very wrong!!", e);
        }
    }

    @Override
    public long allocationSize(ZetherTaxSeal value) {
        return 4L;
    }

    @Override
    public void write(ZetherTaxSeal value, java.nio.ByteBuffer buf) {
        buf.putInt(value.ordinal() + 1);
    }
}





