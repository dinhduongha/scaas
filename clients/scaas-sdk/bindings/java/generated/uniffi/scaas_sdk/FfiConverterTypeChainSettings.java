package uniffi.scaas_sdk;


public enum FfiConverterTypeChainSettings implements FfiConverterRustBuffer<ChainSettings> {
  INSTANCE;

  @Override
  public ChainSettings read(java.nio.ByteBuffer buf) {
    return new ChainSettings(
      FfiConverterSequenceTypeEndpoint.INSTANCE.read(buf),
      FfiConverterBoolean.INSTANCE.read(buf),
      FfiConverterTypeCaps.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(ChainSettings value) {
      return (
            FfiConverterSequenceTypeEndpoint.INSTANCE.allocationSize(value.endpoints()) +
            FfiConverterBoolean.INSTANCE.allocationSize(value.strictMajority()) +
            FfiConverterTypeCaps.INSTANCE.allocationSize(value.caps())
      );
  }

  @Override
  public void write(ChainSettings value, java.nio.ByteBuffer buf) {
      FfiConverterSequenceTypeEndpoint.INSTANCE.write(value.endpoints(), buf);
      FfiConverterBoolean.INSTANCE.write(value.strictMajority(), buf);
      FfiConverterTypeCaps.INSTANCE.write(value.caps(), buf);
  }
}



