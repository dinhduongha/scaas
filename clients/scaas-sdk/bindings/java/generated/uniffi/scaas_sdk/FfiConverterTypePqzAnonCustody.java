package uniffi.scaas_sdk;


public enum FfiConverterTypePqzAnonCustody implements FfiConverterRustBuffer<PqzAnonCustody> {
  INSTANCE;

  @Override
  public PqzAnonCustody read(java.nio.ByteBuffer buf) {
    return new PqzAnonCustody(
      FfiConverterByte.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf),
      FfiConverterTypePqzAnonCustodian.INSTANCE.read(buf),
      FfiConverterTypePqzAnonCustodian.INSTANCE.read(buf),
      FfiConverterTypePqzAnonCustodian.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PqzAnonCustody value) {
      return (
            FfiConverterByte.INSTANCE.allocationSize(value.role()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.member()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.payee()) +
            FfiConverterTypePqzAnonCustodian.INSTANCE.allocationSize(value.spends()) +
            FfiConverterTypePqzAnonCustodian.INSTANCE.allocationSize(value.recovers()) +
            FfiConverterTypePqzAnonCustodian.INSTANCE.allocationSize(value.ragequits())
      );
  }

  @Override
  public void write(PqzAnonCustody value, java.nio.ByteBuffer buf) {
      FfiConverterByte.INSTANCE.write(value.role(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.member(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.payee(), buf);
      FfiConverterTypePqzAnonCustodian.INSTANCE.write(value.spends(), buf);
      FfiConverterTypePqzAnonCustodian.INSTANCE.write(value.recovers(), buf);
      FfiConverterTypePqzAnonCustodian.INSTANCE.write(value.ragequits(), buf);
  }
}



