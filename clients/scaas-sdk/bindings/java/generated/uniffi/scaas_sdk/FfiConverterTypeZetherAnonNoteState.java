package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherAnonNoteState implements FfiConverterRustBuffer<ZetherAnonNoteState> {
    INSTANCE;

    @Override
    public ZetherAnonNoteState read(java.nio.ByteBuffer buf) {
        try {
            return ZetherAnonNoteState.values()[buf.getInt() - 1];
        } catch (java.lang.IndexOutOfBoundsException e) {
            throw new java.lang.RuntimeException("invalid enum value, something is very wrong!!", e);
        }
    }

    @Override
    public long allocationSize(ZetherAnonNoteState value) {
        return 4L;
    }

    @Override
    public void write(ZetherAnonNoteState value, java.nio.ByteBuffer buf) {
        buf.putInt(value.ordinal() + 1);
    }
}





