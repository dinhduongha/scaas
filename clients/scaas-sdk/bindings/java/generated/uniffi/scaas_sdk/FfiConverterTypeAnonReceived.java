package uniffi.scaas_sdk;


public enum FfiConverterTypeAnonReceived implements FfiConverterRustBuffer<AnonReceived> {
  INSTANCE;

  @Override
  public AnonReceived read(java.nio.ByteBuffer buf) {
    return new AnonReceived(
      FfiConverterOptionalString.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(AnonReceived value) {
      return (
            FfiConverterOptionalString.INSTANCE.allocationSize(value.op()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.request()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.owed())
      );
  }

  @Override
  public void write(AnonReceived value, java.nio.ByteBuffer buf) {
      FfiConverterOptionalString.INSTANCE.write(value.op(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.request(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.owed(), buf);
  }
}



