package uniffi.scaas_sdk;


public enum FfiConverterTypeEndpointList implements FfiConverterRustBuffer<EndpointList> {
    INSTANCE;

    @Override
    public EndpointList read(java.nio.ByteBuffer buf) {
        try {
            return EndpointList.values()[buf.getInt() - 1];
        } catch (java.lang.IndexOutOfBoundsException e) {
            throw new java.lang.RuntimeException("invalid enum value, something is very wrong!!", e);
        }
    }

    @Override
    public long allocationSize(EndpointList value) {
        return 4L;
    }

    @Override
    public void write(EndpointList value, java.nio.ByteBuffer buf) {
        buf.putInt(value.ordinal() + 1);
    }
}





