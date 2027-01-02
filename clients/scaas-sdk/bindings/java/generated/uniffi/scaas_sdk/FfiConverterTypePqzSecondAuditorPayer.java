package uniffi.scaas_sdk;


public enum FfiConverterTypePqzSecondAuditorPayer implements FfiConverterRustBuffer<PqzSecondAuditorPayer> {
  INSTANCE;

  @Override
  public PqzSecondAuditorPayer read(java.nio.ByteBuffer buf) {
    return new PqzSecondAuditorPayer(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PqzSecondAuditorPayer value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.ua()) +
            FfiConverterLong.INSTANCE.allocationSize(value.sendCounter())
      );
  }

  @Override
  public void write(PqzSecondAuditorPayer value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.ua(), buf);
      FfiConverterLong.INSTANCE.write(value.sendCounter(), buf);
  }
}



