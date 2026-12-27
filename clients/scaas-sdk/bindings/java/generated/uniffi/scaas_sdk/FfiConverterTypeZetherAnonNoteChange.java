package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherAnonNoteChange implements FfiConverterRustBuffer<ZetherAnonNoteChange> {
    INSTANCE;

    @Override
    public ZetherAnonNoteChange read(java.nio.ByteBuffer buf) {
        try {
            return ZetherAnonNoteChange.values()[buf.getInt() - 1];
        } catch (java.lang.IndexOutOfBoundsException e) {
            throw new java.lang.RuntimeException("invalid enum value, something is very wrong!!", e);
        }
    }

    @Override
    public long allocationSize(ZetherAnonNoteChange value) {
        return 4L;
    }

    @Override
    public void write(ZetherAnonNoteChange value, java.nio.ByteBuffer buf) {
        buf.putInt(value.ordinal() + 1);
    }
}





