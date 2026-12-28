package uniffi.scaas_sdk;


public enum FfiConverterTypePqzReceivedTax implements FfiConverterRustBuffer<PqzReceivedTax> {
  INSTANCE;

  @Override
  public PqzReceivedTax read(java.nio.ByteBuffer buf) {
    return new PqzReceivedTax(
      FfiConverterTypePqzTaxRole.INSTANCE.read(buf),
      FfiConverterByte.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PqzReceivedTax value) {
      return (
            FfiConverterTypePqzTaxRole.INSTANCE.allocationSize(value.role()) +
            FfiConverterByte.INSTANCE.allocationSize(value.taxClass()) +
            FfiConverterString.INSTANCE.allocationSize(value.payId())
      );
  }

  @Override
  public void write(PqzReceivedTax value, java.nio.ByteBuffer buf) {
      FfiConverterTypePqzTaxRole.INSTANCE.write(value.role(), buf);
      FfiConverterByte.INSTANCE.write(value.taxClass(), buf);
      FfiConverterString.INSTANCE.write(value.payId(), buf);
  }
}



