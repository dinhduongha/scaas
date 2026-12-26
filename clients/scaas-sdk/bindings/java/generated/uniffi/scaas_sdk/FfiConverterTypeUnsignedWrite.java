package uniffi.scaas_sdk;


public enum FfiConverterTypeUnsignedWrite implements FfiConverterRustBuffer<UnsignedWrite> {
  INSTANCE;

  @Override
  public UnsignedWrite read(java.nio.ByteBuffer buf) {
    return new UnsignedWrite(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterSequenceTypeReviewField.INSTANCE.read(buf),
      FfiConverterTypeStepGas.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterInteger.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(UnsignedWrite value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.entry()) +
            FfiConverterSequenceTypeReviewField.INSTANCE.allocationSize(value.review()) +
            FfiConverterTypeStepGas.INSTANCE.allocationSize(value.gas()) +
            FfiConverterString.INSTANCE.allocationSize(value.maxCost()) +
            FfiConverterInteger.INSTANCE.allocationSize(value.signatures())
      );
  }

  @Override
  public void write(UnsignedWrite value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.entry(), buf);
      FfiConverterSequenceTypeReviewField.INSTANCE.write(value.review(), buf);
      FfiConverterTypeStepGas.INSTANCE.write(value.gas(), buf);
      FfiConverterString.INSTANCE.write(value.maxCost(), buf);
      FfiConverterInteger.INSTANCE.write(value.signatures(), buf);
  }
}



