package uniffi.scaas_sdk;


public enum FfiConverterTypeAdminAct implements FfiConverterRustBuffer<AdminAct> {
    INSTANCE;

    @Override
    public AdminAct read(java.nio.ByteBuffer buf) {
        try {
            return AdminAct.values()[buf.getInt() - 1];
        } catch (java.lang.IndexOutOfBoundsException e) {
            throw new java.lang.RuntimeException("invalid enum value, something is very wrong!!", e);
        }
    }

    @Override
    public long allocationSize(AdminAct value) {
        return 4L;
    }

    @Override
    public void write(AdminAct value, java.nio.ByteBuffer buf) {
        buf.putInt(value.ordinal() + 1);
    }
}





