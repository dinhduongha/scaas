package uniffi.scaas_sdk;


public enum FfiConverterTypePqzTaxReread implements FfiConverterRustBuffer<PqzTaxReread> {
  INSTANCE;

  @Override
  public PqzTaxReread read(java.nio.ByteBuffer buf) {
    return new PqzTaxReread(
      FfiConverterSequenceTypePqzTaxChange.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PqzTaxReread value) {
      return (
            FfiConverterSequenceTypePqzTaxChange.INSTANCE.allocationSize(value.changes()) +
            FfiConverterString.INSTANCE.allocationSize(value.confirm())
      );
  }

  @Override
  public void write(PqzTaxReread value, java.nio.ByteBuffer buf) {
      FfiConverterSequenceTypePqzTaxChange.INSTANCE.write(value.changes(), buf);
      FfiConverterString.INSTANCE.write(value.confirm(), buf);
  }
}



