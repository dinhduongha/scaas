package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherAnonViewKey implements FfiConverter<ZetherAnonViewKey, java.lang.Long> {
    INSTANCE;

    @Override
    public java.lang.Long lower(ZetherAnonViewKey value) {
        return value.uniffiCloneHandle();
    }

    @Override
    public ZetherAnonViewKey lift(java.lang.Long value) {
        return new ZetherAnonViewKey(UniffiWithHandle.INSTANCE, value);
    }

    @Override
    public ZetherAnonViewKey read(java.nio.ByteBuffer buf) {
        // The Rust code always writes handles as 8 bytes, and will
        // fail to compile if they don't fit.
        return lift(buf.getLong());
    }

    @Override
    public long allocationSize(ZetherAnonViewKey value) {
        return 8L;
    }

    @Override
    public void write(ZetherAnonViewKey value, java.nio.ByteBuffer buf) {
        // The Rust code always expects handles written as 8 bytes,
        // and will fail to compile if they don't fit.
        buf.putLong(lower(value));
    }
}



