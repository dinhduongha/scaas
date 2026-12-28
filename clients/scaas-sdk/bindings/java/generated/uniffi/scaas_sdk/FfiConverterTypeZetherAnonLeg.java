package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherAnonLeg implements FfiConverterRustBuffer<ZetherAnonLeg> {
    INSTANCE;

    @Override
    public ZetherAnonLeg read(java.nio.ByteBuffer buf) {
        try {
            return ZetherAnonLeg.values()[buf.getInt() - 1];
        } catch (java.lang.IndexOutOfBoundsException e) {
            throw new java.lang.RuntimeException("invalid enum value, something is very wrong!!", e);
        }
    }

    @Override
    public long allocationSize(ZetherAnonLeg value) {
        return 4L;
    }

    @Override
    public void write(ZetherAnonLeg value, java.nio.ByteBuffer buf) {
        buf.putInt(value.ordinal() + 1);
    }
}





