package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherAnonCustodyDeposit implements FfiConverterRustBuffer<ZetherAnonCustodyDeposit> {
  INSTANCE;

  @Override
  public ZetherAnonCustodyDeposit read(java.nio.ByteBuffer buf) {
    return new ZetherAnonCustodyDeposit(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterOptionalTypeAnonPayeeTerms.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterTypeZetherAnonGroupDeposit.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(ZetherAnonCustodyDeposit value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.denomination()) +
            FfiConverterOptionalTypeAnonPayeeTerms.INSTANCE.allocationSize(value.payee()) +
            FfiConverterLong.INSTANCE.allocationSize(value.validUntilBlock()) +
            FfiConverterTypeZetherAnonGroupDeposit.INSTANCE.allocationSize(value.built())
      );
  }

  @Override
  public void write(ZetherAnonCustodyDeposit value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.denomination(), buf);
      FfiConverterOptionalTypeAnonPayeeTerms.INSTANCE.write(value.payee(), buf);
      FfiConverterLong.INSTANCE.write(value.validUntilBlock(), buf);
      FfiConverterTypeZetherAnonGroupDeposit.INSTANCE.write(value.built(), buf);
  }
}



