package uniffi.scaas_sdk;


public enum FfiConverterTypePqzAnonGroupDepositPublic implements FfiConverterRustBuffer<PqzAnonGroupDepositPublic> {
  INSTANCE;

  @Override
  public PqzAnonGroupDepositPublic read(java.nio.ByteBuffer buf) {
    return new PqzAnonGroupDepositPublic(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterTypePqzAnonDelivery.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PqzAnonGroupDepositPublic value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.nonce()) +
            FfiConverterString.INSTANCE.allocationSize(value.salt()) +
            FfiConverterString.INSTANCE.allocationSize(value.precommitment()) +
            FfiConverterTypePqzAnonDelivery.INSTANCE.allocationSize(value.delivery())
      );
  }

  @Override
  public void write(PqzAnonGroupDepositPublic value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.nonce(), buf);
      FfiConverterString.INSTANCE.write(value.salt(), buf);
      FfiConverterString.INSTANCE.write(value.precommitment(), buf);
      FfiConverterTypePqzAnonDelivery.INSTANCE.write(value.delivery(), buf);
  }
}



