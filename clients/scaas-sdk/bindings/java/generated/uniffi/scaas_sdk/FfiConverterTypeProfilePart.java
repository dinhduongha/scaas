package uniffi.scaas_sdk;


public enum FfiConverterTypeProfilePart implements FfiConverterRustBuffer<ProfilePart> {
    INSTANCE;

    @Override
    public ProfilePart read(java.nio.ByteBuffer buf) {
        try {
            return ProfilePart.values()[buf.getInt() - 1];
        } catch (java.lang.IndexOutOfBoundsException e) {
            throw new java.lang.RuntimeException("invalid enum value, something is very wrong!!", e);
        }
    }

    @Override
    public long allocationSize(ProfilePart value) {
        return 4L;
    }

    @Override
    public void write(ProfilePart value, java.nio.ByteBuffer buf) {
        buf.putInt(value.ordinal() + 1);
    }
}





