package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherAnonGroupDeposit implements FfiConverterRustBuffer<ZetherAnonGroupDeposit> {
  INSTANCE;

  @Override
  public ZetherAnonGroupDeposit read(java.nio.ByteBuffer buf) {
    return new ZetherAnonGroupDeposit(
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterTypeZetherAnonDelivery.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(ZetherAnonGroupDeposit value) {
      return (
            FfiConverterLong.INSTANCE.allocationSize(value.nonce()) +
            FfiConverterString.INSTANCE.allocationSize(value.rightPair()) +
            FfiConverterString.INSTANCE.allocationSize(value.salt()) +
            FfiConverterTypeZetherAnonDelivery.INSTANCE.allocationSize(value.delivery()) +
            FfiConverterString.INSTANCE.allocationSize(value.label()) +
            FfiConverterString.INSTANCE.allocationSize(value.leaf()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.builder())
      );
  }

  @Override
  public void write(ZetherAnonGroupDeposit value, java.nio.ByteBuffer buf) {
      FfiConverterLong.INSTANCE.write(value.nonce(), buf);
      FfiConverterString.INSTANCE.write(value.rightPair(), buf);
      FfiConverterString.INSTANCE.write(value.salt(), buf);
      FfiConverterTypeZetherAnonDelivery.INSTANCE.write(value.delivery(), buf);
      FfiConverterString.INSTANCE.write(value.label(), buf);
      FfiConverterString.INSTANCE.write(value.leaf(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.builder(), buf);
  }
}



