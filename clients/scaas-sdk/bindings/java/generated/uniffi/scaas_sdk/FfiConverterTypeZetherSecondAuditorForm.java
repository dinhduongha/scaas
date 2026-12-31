package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherSecondAuditorForm implements FfiConverterRustBuffer<ZetherSecondAuditorForm> {
    INSTANCE;

    @Override
    public ZetherSecondAuditorForm read(java.nio.ByteBuffer buf) {
        try {
            return ZetherSecondAuditorForm.values()[buf.getInt() - 1];
        } catch (java.lang.IndexOutOfBoundsException e) {
            throw new java.lang.RuntimeException("invalid enum value, something is very wrong!!", e);
        }
    }

    @Override
    public long allocationSize(ZetherSecondAuditorForm value) {
        return 4L;
    }

    @Override
    public void write(ZetherSecondAuditorForm value, java.nio.ByteBuffer buf) {
        buf.putInt(value.ordinal() + 1);
    }
}





