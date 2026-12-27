package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherAnonCustodian implements FfiConverterRustBuffer<ZetherAnonCustodian> {
    INSTANCE;

    @Override
    public ZetherAnonCustodian read(java.nio.ByteBuffer buf) {
        try {
            return ZetherAnonCustodian.values()[buf.getInt() - 1];
        } catch (java.lang.IndexOutOfBoundsException e) {
            throw new java.lang.RuntimeException("invalid enum value, something is very wrong!!", e);
        }
    }

    @Override
    public long allocationSize(ZetherAnonCustodian value) {
        return 4L;
    }

    @Override
    public void write(ZetherAnonCustodian value, java.nio.ByteBuffer buf) {
        buf.putInt(value.ordinal() + 1);
    }
}





