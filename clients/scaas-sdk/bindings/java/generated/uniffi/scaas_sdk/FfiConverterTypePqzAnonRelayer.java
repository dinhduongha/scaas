package uniffi.scaas_sdk;


public enum FfiConverterTypePqzAnonRelayer implements FfiConverterRustBuffer<PqzAnonRelayer> {
  INSTANCE;

  @Override
  public PqzAnonRelayer read(java.nio.ByteBuffer buf) {
    return new PqzAnonRelayer(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PqzAnonRelayer value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.relayer()) +
            FfiConverterString.INSTANCE.allocationSize(value.feeRecipient()) +
            FfiConverterString.INSTANCE.allocationSize(value.fee()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.feeB()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.feeL())
      );
  }

  @Override
  public void write(PqzAnonRelayer value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.relayer(), buf);
      FfiConverterString.INSTANCE.write(value.feeRecipient(), buf);
      FfiConverterString.INSTANCE.write(value.fee(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.feeB(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.feeL(), buf);
  }
}



