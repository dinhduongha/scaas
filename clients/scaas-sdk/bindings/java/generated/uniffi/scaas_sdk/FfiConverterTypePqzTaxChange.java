package uniffi.scaas_sdk;


public enum FfiConverterTypePqzTaxChange implements FfiConverterRustBuffer<PqzTaxChange> {
  INSTANCE;

  @Override
  public PqzTaxChange read(java.nio.ByteBuffer buf) {
    return new PqzTaxChange(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PqzTaxChange value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.item()) +
            FfiConverterString.INSTANCE.allocationSize(value.was()) +
            FfiConverterString.INSTANCE.allocationSize(value.now())
      );
  }

  @Override
  public void write(PqzTaxChange value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.item(), buf);
      FfiConverterString.INSTANCE.write(value.was(), buf);
      FfiConverterString.INSTANCE.write(value.now(), buf);
  }
}



