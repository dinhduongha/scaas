package uniffi.scaas_sdk;


public enum FfiConverterTypePqzAnonSpend implements FfiConverterRustBuffer<PqzAnonSpend> {
  INSTANCE;

  @Override
  public PqzAnonSpend read(java.nio.ByteBuffer buf) {
    return new PqzAnonSpend(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterTypePqzAnonAmount.INSTANCE.read(buf),
      FfiConverterBoolean.INSTANCE.read(buf),
      FfiConverterOptionalTypePqzAnonOwes.INSTANCE.read(buf),
      FfiConverterOptionalTypePqzAnonTaxPaid.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PqzAnonSpend value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.nullifier()) +
            FfiConverterTypePqzAnonAmount.INSTANCE.allocationSize(value.amount()) +
            FfiConverterBoolean.INSTANCE.allocationSize(value.hidden()) +
            FfiConverterOptionalTypePqzAnonOwes.INSTANCE.allocationSize(value.owes()) +
            FfiConverterOptionalTypePqzAnonTaxPaid.INSTANCE.allocationSize(value.tax())
      );
  }

  @Override
  public void write(PqzAnonSpend value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.nullifier(), buf);
      FfiConverterTypePqzAnonAmount.INSTANCE.write(value.amount(), buf);
      FfiConverterBoolean.INSTANCE.write(value.hidden(), buf);
      FfiConverterOptionalTypePqzAnonOwes.INSTANCE.write(value.owes(), buf);
      FfiConverterOptionalTypePqzAnonTaxPaid.INSTANCE.write(value.tax(), buf);
  }
}



