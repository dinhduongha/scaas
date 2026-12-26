package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherTransfer implements FfiConverterRustBuffer<ZetherTransfer> {
  INSTANCE;

  @Override
  public ZetherTransfer read(java.nio.ByteBuffer buf) {
    return new ZetherTransfer(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterInteger.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterTypeEnvelope.INSTANCE.read(buf),
      FfiConverterOptionalInteger.INSTANCE.read(buf),
      FfiConverterOptionalInteger.INSTANCE.read(buf),
      FfiConverterOptionalTypeZetherAuditorChoice.INSTANCE.read(buf),
      FfiConverterOptionalTypeZetherAuditorOf.INSTANCE.read(buf),
      FfiConverterByte.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(ZetherTransfer value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.seed()) +
            FfiConverterInteger.INSTANCE.allocationSize(value.account()) +
            FfiConverterString.INSTANCE.allocationSize(value.chain()) +
            FfiConverterString.INSTANCE.allocationSize(value.token()) +
            FfiConverterString.INSTANCE.allocationSize(value.batch()) +
            FfiConverterString.INSTANCE.allocationSize(value.toUa()) +
            FfiConverterString.INSTANCE.allocationSize(value.amount()) +
            FfiConverterLong.INSTANCE.allocationSize(value.validUntilBlock()) +
            FfiConverterTypeEnvelope.INSTANCE.allocationSize(value.envelope()) +
            FfiConverterOptionalInteger.INSTANCE.allocationSize(value.tableBits()) +
            FfiConverterOptionalInteger.INSTANCE.allocationSize(value.boundBits()) +
            FfiConverterOptionalTypeZetherAuditorChoice.INSTANCE.allocationSize(value.auditor()) +
            FfiConverterOptionalTypeZetherAuditorOf.INSTANCE.allocationSize(value.auditorOf()) +
            FfiConverterByte.INSTANCE.allocationSize(value.auditorCheck()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.rebuilds())
      );
  }

  @Override
  public void write(ZetherTransfer value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.seed(), buf);
      FfiConverterInteger.INSTANCE.write(value.account(), buf);
      FfiConverterString.INSTANCE.write(value.chain(), buf);
      FfiConverterString.INSTANCE.write(value.token(), buf);
      FfiConverterString.INSTANCE.write(value.batch(), buf);
      FfiConverterString.INSTANCE.write(value.toUa(), buf);
      FfiConverterString.INSTANCE.write(value.amount(), buf);
      FfiConverterLong.INSTANCE.write(value.validUntilBlock(), buf);
      FfiConverterTypeEnvelope.INSTANCE.write(value.envelope(), buf);
      FfiConverterOptionalInteger.INSTANCE.write(value.tableBits(), buf);
      FfiConverterOptionalInteger.INSTANCE.write(value.boundBits(), buf);
      FfiConverterOptionalTypeZetherAuditorChoice.INSTANCE.write(value.auditor(), buf);
      FfiConverterOptionalTypeZetherAuditorOf.INSTANCE.write(value.auditorOf(), buf);
      FfiConverterByte.INSTANCE.write(value.auditorCheck(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.rebuilds(), buf);
  }
}



