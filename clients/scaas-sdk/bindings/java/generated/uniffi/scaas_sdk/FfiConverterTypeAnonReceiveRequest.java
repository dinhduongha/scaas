package uniffi.scaas_sdk;


public enum FfiConverterTypeAnonReceiveRequest implements FfiConverterRustBuffer<AnonReceiveRequest> {
  INSTANCE;

  @Override
  public AnonReceiveRequest read(java.nio.ByteBuffer buf) {
    return new AnonReceiveRequest(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterTypeKeyRef.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterOptionalInteger.INSTANCE.read(buf),
      FfiConverterOptionalSequenceTypeAnonDedication.INSTANCE.read(buf),
      FfiConverterBoolean.INSTANCE.read(buf),
      FfiConverterBoolean.INSTANCE.read(buf),
      FfiConverterOptionalTypeKeyRef.INSTANCE.read(buf),
      FfiConverterBoolean.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(AnonReceiveRequest value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.seed()) +
            FfiConverterTypeKeyRef.INSTANCE.allocationSize(value.key()) +
            FfiConverterString.INSTANCE.allocationSize(value.chain()) +
            FfiConverterString.INSTANCE.allocationSize(value.token()) +
            FfiConverterLong.INSTANCE.allocationSize(value.version()) +
            FfiConverterOptionalInteger.INSTANCE.allocationSize(value.k()) +
            FfiConverterOptionalSequenceTypeAnonDedication.INSTANCE.allocationSize(value.dedicate()) +
            FfiConverterBoolean.INSTANCE.allocationSize(value.unnamedKey()) +
            FfiConverterBoolean.INSTANCE.allocationSize(value.noRepublication()) +
            FfiConverterOptionalTypeKeyRef.INSTANCE.allocationSize(value.payer()) +
            FfiConverterBoolean.INSTANCE.allocationSize(value.hiddenPayout())
      );
  }

  @Override
  public void write(AnonReceiveRequest value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.seed(), buf);
      FfiConverterTypeKeyRef.INSTANCE.write(value.key(), buf);
      FfiConverterString.INSTANCE.write(value.chain(), buf);
      FfiConverterString.INSTANCE.write(value.token(), buf);
      FfiConverterLong.INSTANCE.write(value.version(), buf);
      FfiConverterOptionalInteger.INSTANCE.write(value.k(), buf);
      FfiConverterOptionalSequenceTypeAnonDedication.INSTANCE.write(value.dedicate(), buf);
      FfiConverterBoolean.INSTANCE.write(value.unnamedKey(), buf);
      FfiConverterBoolean.INSTANCE.write(value.noRepublication(), buf);
      FfiConverterOptionalTypeKeyRef.INSTANCE.write(value.payer(), buf);
      FfiConverterBoolean.INSTANCE.write(value.hiddenPayout(), buf);
  }
}



