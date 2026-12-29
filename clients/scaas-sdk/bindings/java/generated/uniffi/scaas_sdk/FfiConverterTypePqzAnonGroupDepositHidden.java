package uniffi.scaas_sdk;


public enum FfiConverterTypePqzAnonGroupDepositHidden implements FfiConverterRustBuffer<PqzAnonGroupDepositHidden> {
  INSTANCE;

  @Override
  public PqzAnonGroupDepositHidden read(java.nio.ByteBuffer buf) {
    return new PqzAnonGroupDepositHidden(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterTypePqzAnonDelivery.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PqzAnonGroupDepositHidden value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.nonce()) +
            FfiConverterString.INSTANCE.allocationSize(value.statement()) +
            FfiConverterString.INSTANCE.allocationSize(value.proof()) +
            FfiConverterString.INSTANCE.allocationSize(value.ownTag()) +
            FfiConverterString.INSTANCE.allocationSize(value.memo()) +
            FfiConverterString.INSTANCE.allocationSize(value.commitment()) +
            FfiConverterTypePqzAnonDelivery.INSTANCE.allocationSize(value.delivery())
      );
  }

  @Override
  public void write(PqzAnonGroupDepositHidden value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.nonce(), buf);
      FfiConverterString.INSTANCE.write(value.statement(), buf);
      FfiConverterString.INSTANCE.write(value.proof(), buf);
      FfiConverterString.INSTANCE.write(value.ownTag(), buf);
      FfiConverterString.INSTANCE.write(value.memo(), buf);
      FfiConverterString.INSTANCE.write(value.commitment(), buf);
      FfiConverterTypePqzAnonDelivery.INSTANCE.write(value.delivery(), buf);
  }
}



