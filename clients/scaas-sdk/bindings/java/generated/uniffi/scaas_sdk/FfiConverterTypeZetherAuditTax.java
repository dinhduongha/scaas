package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherAuditTax implements FfiConverterRustBuffer<ZetherAuditTax> {
  INSTANCE;

  @Override
  public ZetherAuditTax read(java.nio.ByteBuffer buf) {
    return new ZetherAuditTax(
      FfiConverterByte.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(ZetherAuditTax value) {
      return (
            FfiConverterByte.INSTANCE.allocationSize(value.taxClass()) +
            FfiConverterString.INSTANCE.allocationSize(value.payee()) +
            FfiConverterString.INSTANCE.allocationSize(value.taxAccount()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.feePayee()) +
            FfiConverterString.INSTANCE.allocationSize(value.payId())
      );
  }

  @Override
  public void write(ZetherAuditTax value, java.nio.ByteBuffer buf) {
      FfiConverterByte.INSTANCE.write(value.taxClass(), buf);
      FfiConverterString.INSTANCE.write(value.payee(), buf);
      FfiConverterString.INSTANCE.write(value.taxAccount(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.feePayee(), buf);
      FfiConverterString.INSTANCE.write(value.payId(), buf);
  }
}



