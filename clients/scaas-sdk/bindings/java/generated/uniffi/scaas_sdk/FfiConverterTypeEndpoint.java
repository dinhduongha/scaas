package uniffi.scaas_sdk;


public enum FfiConverterTypeEndpoint implements FfiConverterRustBuffer<Endpoint> {
  INSTANCE;

  @Override
  public Endpoint read(java.nio.ByteBuffer buf) {
    return new Endpoint(
      FfiConverterTypeEndpointList.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterBoolean.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(Endpoint value) {
      return (
            FfiConverterTypeEndpointList.INSTANCE.allocationSize(value.list()) +
            FfiConverterString.INSTANCE.allocationSize(value.label()) +
            FfiConverterString.INSTANCE.allocationSize(value.url()) +
            FfiConverterBoolean.INSTANCE.allocationSize(value.first())
      );
  }

  @Override
  public void write(Endpoint value, java.nio.ByteBuffer buf) {
      FfiConverterTypeEndpointList.INSTANCE.write(value.list(), buf);
      FfiConverterString.INSTANCE.write(value.label(), buf);
      FfiConverterString.INSTANCE.write(value.url(), buf);
      FfiConverterBoolean.INSTANCE.write(value.first(), buf);
  }
}



