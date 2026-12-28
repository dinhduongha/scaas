package uniffi.scaas_sdk;


public enum FfiConverterTypePqzUnread implements FfiConverterRustBuffer<PqzUnread> {
    INSTANCE;

    @Override
    public PqzUnread read(java.nio.ByteBuffer buf) {
        try {
            return PqzUnread.values()[buf.getInt() - 1];
        } catch (java.lang.IndexOutOfBoundsException e) {
            throw new java.lang.RuntimeException("invalid enum value, something is very wrong!!", e);
        }
    }

    @Override
    public long allocationSize(PqzUnread value) {
        return 4L;
    }

    @Override
    public void write(PqzUnread value, java.nio.ByteBuffer buf) {
        buf.putInt(value.ordinal() + 1);
    }
}





