package uniffi.scaas_sdk;


public enum FfiConverterTypeAnonPayeeTerms implements FfiConverterRustBuffer<AnonPayeeTerms> {
  INSTANCE;

  @Override
  public AnonPayeeTerms read(java.nio.ByteBuffer buf) {
    return new AnonPayeeTerms(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterInteger.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(AnonPayeeTerms value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.recipient()) +
            FfiConverterLong.INSTANCE.allocationSize(value.kemVersion()) +
            FfiConverterString.INSTANCE.allocationSize(value.kemPkHash()) +
            FfiConverterInteger.INSTANCE.allocationSize(value.k()) +
            FfiConverterString.INSTANCE.allocationSize(value.aK())
      );
  }

  @Override
  public void write(AnonPayeeTerms value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.recipient(), buf);
      FfiConverterLong.INSTANCE.write(value.kemVersion(), buf);
      FfiConverterString.INSTANCE.write(value.kemPkHash(), buf);
      FfiConverterInteger.INSTANCE.write(value.k(), buf);
      FfiConverterString.INSTANCE.write(value.aK(), buf);
  }
}



