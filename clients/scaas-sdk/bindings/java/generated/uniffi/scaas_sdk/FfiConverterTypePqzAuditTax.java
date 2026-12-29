package uniffi.scaas_sdk;


public enum FfiConverterTypePqzAuditTax implements FfiConverterRustBuffer<PqzAuditTax> {
  INSTANCE;

  @Override
  public PqzAuditTax read(java.nio.ByteBuffer buf) {
    return new PqzAuditTax(
      FfiConverterByte.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterOptionalTypeInvoiceReference.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PqzAuditTax value) {
      return (
            FfiConverterByte.INSTANCE.allocationSize(value.taxClass()) +
            FfiConverterString.INSTANCE.allocationSize(value.payee()) +
            FfiConverterString.INSTANCE.allocationSize(value.taxAccount()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.feePayee()) +
            FfiConverterString.INSTANCE.allocationSize(value.payId()) +
            FfiConverterOptionalTypeInvoiceReference.INSTANCE.allocationSize(value.reference())
      );
  }

  @Override
  public void write(PqzAuditTax value, java.nio.ByteBuffer buf) {
      FfiConverterByte.INSTANCE.write(value.taxClass(), buf);
      FfiConverterString.INSTANCE.write(value.payee(), buf);
      FfiConverterString.INSTANCE.write(value.taxAccount(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.feePayee(), buf);
      FfiConverterString.INSTANCE.write(value.payId(), buf);
      FfiConverterOptionalTypeInvoiceReference.INSTANCE.write(value.reference(), buf);
  }
}



