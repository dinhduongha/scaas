package uniffi.scaas_sdk;


public enum FfiConverterTypePqzHiddenFee implements FfiConverterRustBuffer<PqzHiddenFee> {
  INSTANCE;

  @Override
  public PqzHiddenFee read(java.nio.ByteBuffer buf) {
    return new PqzHiddenFee(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PqzHiddenFee value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.payee()) +
            FfiConverterString.INSTANCE.allocationSize(value.amount())
      );
  }

  @Override
  public void write(PqzHiddenFee value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.payee(), buf);
      FfiConverterString.INSTANCE.write(value.amount(), buf);
  }
}



