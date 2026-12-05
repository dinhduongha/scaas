package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherAuditorChoice implements FfiConverterRustBuffer<ZetherAuditorChoice> {
    INSTANCE;

    @Override
    public ZetherAuditorChoice read(java.nio.ByteBuffer buf) {
        try {
            return ZetherAuditorChoice.values()[buf.getInt() - 1];
        } catch (java.lang.IndexOutOfBoundsException e) {
            throw new java.lang.RuntimeException("invalid enum value, something is very wrong!!", e);
        }
    }

    @Override
    public long allocationSize(ZetherAuditorChoice value) {
        return 4L;
    }

    @Override
    public void write(ZetherAuditorChoice value, java.nio.ByteBuffer buf) {
        buf.putInt(value.ordinal() + 1);
    }
}





