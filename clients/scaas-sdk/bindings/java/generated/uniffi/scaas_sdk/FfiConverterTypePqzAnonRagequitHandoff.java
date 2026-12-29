package uniffi.scaas_sdk;


public enum FfiConverterTypePqzAnonRagequitHandoff implements FfiConverterRustBuffer<PqzAnonRagequitHandoff> {
  INSTANCE;

  @Override
  public PqzAnonRagequitHandoff read(java.nio.ByteBuffer buf) {
    return new PqzAnonRagequitHandoff(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterInteger.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterByte.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PqzAnonRagequitHandoff value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.chainUid()) +
            FfiConverterString.INSTANCE.allocationSize(value.token()) +
            FfiConverterString.INSTANCE.allocationSize(value.depositor()) +
            FfiConverterLong.INSTANCE.allocationSize(value.depositNo()) +
            FfiConverterInteger.INSTANCE.allocationSize(value.leafIndex()) +
            FfiConverterString.INSTANCE.allocationSize(value.nullifier()) +
            FfiConverterByte.INSTANCE.allocationSize(value.payout()) +
            FfiConverterString.INSTANCE.allocationSize(value.amount()) +
            FfiConverterLong.INSTANCE.allocationSize(value.keyVersion()) +
            FfiConverterString.INSTANCE.allocationSize(value.salt()) +
            FfiConverterString.INSTANCE.allocationSize(value.openingsHash()) +
            FfiConverterLong.INSTANCE.allocationSize(value.validUntilBlock()) +
            FfiConverterString.INSTANCE.allocationSize(value.proof())
      );
  }

  @Override
  public void write(PqzAnonRagequitHandoff value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.chainUid(), buf);
      FfiConverterString.INSTANCE.write(value.token(), buf);
      FfiConverterString.INSTANCE.write(value.depositor(), buf);
      FfiConverterLong.INSTANCE.write(value.depositNo(), buf);
      FfiConverterInteger.INSTANCE.write(value.leafIndex(), buf);
      FfiConverterString.INSTANCE.write(value.nullifier(), buf);
      FfiConverterByte.INSTANCE.write(value.payout(), buf);
      FfiConverterString.INSTANCE.write(value.amount(), buf);
      FfiConverterLong.INSTANCE.write(value.keyVersion(), buf);
      FfiConverterString.INSTANCE.write(value.salt(), buf);
      FfiConverterString.INSTANCE.write(value.openingsHash(), buf);
      FfiConverterLong.INSTANCE.write(value.validUntilBlock(), buf);
      FfiConverterString.INSTANCE.write(value.proof(), buf);
  }
}



