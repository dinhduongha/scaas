package uniffi.scaas_sdk;


public enum FfiConverterTypePqzSecondAuditorForm implements FfiConverterRustBuffer<PqzSecondAuditorForm> {
    INSTANCE;

    @Override
    public PqzSecondAuditorForm read(java.nio.ByteBuffer buf) {
        try {
            return PqzSecondAuditorForm.values()[buf.getInt() - 1];
        } catch (java.lang.IndexOutOfBoundsException e) {
            throw new java.lang.RuntimeException("invalid enum value, something is very wrong!!", e);
        }
    }

    @Override
    public long allocationSize(PqzSecondAuditorForm value) {
        return 4L;
    }

    @Override
    public void write(PqzSecondAuditorForm value, java.nio.ByteBuffer buf) {
        buf.putInt(value.ordinal() + 1);
    }
}





