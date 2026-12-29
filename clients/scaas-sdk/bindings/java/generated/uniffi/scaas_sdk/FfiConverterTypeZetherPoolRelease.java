package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherPoolRelease implements FfiConverterRustBuffer<ZetherPoolRelease> {
  INSTANCE;

  @Override
  public ZetherPoolRelease read(java.nio.ByteBuffer buf) {
    return new ZetherPoolRelease(
      FfiConverterSequenceTypeEndpointConfig.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterOptionalInt64Array.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(ZetherPoolRelease value) {
      return (
            FfiConverterSequenceTypeEndpointConfig.INSTANCE.allocationSize(value.transcript()) +
            FfiConverterString.INSTANCE.allocationSize(value.transcriptSha256()) +
            FfiConverterOptionalInt64Array.INSTANCE.allocationSize(value.validBlocks())
      );
  }

  @Override
  public void write(ZetherPoolRelease value, java.nio.ByteBuffer buf) {
      FfiConverterSequenceTypeEndpointConfig.INSTANCE.write(value.transcript(), buf);
      FfiConverterString.INSTANCE.write(value.transcriptSha256(), buf);
      FfiConverterOptionalInt64Array.INSTANCE.write(value.validBlocks(), buf);
  }
}



