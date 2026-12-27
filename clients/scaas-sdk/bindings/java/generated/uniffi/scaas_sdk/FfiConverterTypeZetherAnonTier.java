package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherAnonTier implements FfiConverterRustBuffer<ZetherAnonTier> {
    INSTANCE;

    @Override
    public ZetherAnonTier read(java.nio.ByteBuffer buf) {
        try {
            return ZetherAnonTier.values()[buf.getInt() - 1];
        } catch (java.lang.IndexOutOfBoundsException e) {
            throw new java.lang.RuntimeException("invalid enum value, something is very wrong!!", e);
        }
    }

    @Override
    public long allocationSize(ZetherAnonTier value) {
        return 4L;
    }

    @Override
    public void write(ZetherAnonTier value, java.nio.ByteBuffer buf) {
        buf.putInt(value.ordinal() + 1);
    }
}





