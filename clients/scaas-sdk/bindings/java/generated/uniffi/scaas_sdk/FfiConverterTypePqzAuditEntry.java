package uniffi.scaas_sdk;


public enum FfiConverterTypePqzAuditEntry implements FfiConverterRustBuffer<PqzAuditEntry> {
    INSTANCE;

    @Override
    public PqzAuditEntry read(java.nio.ByteBuffer buf) {
        try {
            return PqzAuditEntry.values()[buf.getInt() - 1];
        } catch (java.lang.IndexOutOfBoundsException e) {
            throw new java.lang.RuntimeException("invalid enum value, something is very wrong!!", e);
        }
    }

    @Override
    public long allocationSize(PqzAuditEntry value) {
        return 4L;
    }

    @Override
    public void write(PqzAuditEntry value, java.nio.ByteBuffer buf) {
        buf.putInt(value.ordinal() + 1);
    }
}





