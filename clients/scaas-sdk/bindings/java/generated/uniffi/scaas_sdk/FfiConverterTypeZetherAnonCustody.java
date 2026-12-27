package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherAnonCustody implements FfiConverterRustBuffer<ZetherAnonCustody> {
  INSTANCE;

  @Override
  public ZetherAnonCustody read(java.nio.ByteBuffer buf) {
    return new ZetherAnonCustody(
      FfiConverterByte.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf),
      FfiConverterTypeZetherAnonCustodian.INSTANCE.read(buf),
      FfiConverterTypeZetherAnonCustodian.INSTANCE.read(buf),
      FfiConverterTypeZetherAnonCustodian.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(ZetherAnonCustody value) {
      return (
            FfiConverterByte.INSTANCE.allocationSize(value.role()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.member()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.payee()) +
            FfiConverterTypeZetherAnonCustodian.INSTANCE.allocationSize(value.spends()) +
            FfiConverterTypeZetherAnonCustodian.INSTANCE.allocationSize(value.recovers()) +
            FfiConverterTypeZetherAnonCustodian.INSTANCE.allocationSize(value.ragequits())
      );
  }

  @Override
  public void write(ZetherAnonCustody value, java.nio.ByteBuffer buf) {
      FfiConverterByte.INSTANCE.write(value.role(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.member(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.payee(), buf);
      FfiConverterTypeZetherAnonCustodian.INSTANCE.write(value.spends(), buf);
      FfiConverterTypeZetherAnonCustodian.INSTANCE.write(value.recovers(), buf);
      FfiConverterTypeZetherAnonCustodian.INSTANCE.write(value.ragequits(), buf);
  }
}



