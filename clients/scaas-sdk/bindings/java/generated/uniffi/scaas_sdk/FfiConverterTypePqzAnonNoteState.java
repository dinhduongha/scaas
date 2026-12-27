package uniffi.scaas_sdk;


public enum FfiConverterTypePqzAnonNoteState implements FfiConverterRustBuffer<PqzAnonNoteState> {
    INSTANCE;

    @Override
    public PqzAnonNoteState read(java.nio.ByteBuffer buf) {
        try {
            return PqzAnonNoteState.values()[buf.getInt() - 1];
        } catch (java.lang.IndexOutOfBoundsException e) {
            throw new java.lang.RuntimeException("invalid enum value, something is very wrong!!", e);
        }
    }

    @Override
    public long allocationSize(PqzAnonNoteState value) {
        return 4L;
    }

    @Override
    public void write(PqzAnonNoteState value, java.nio.ByteBuffer buf) {
        buf.putInt(value.ordinal() + 1);
    }
}





