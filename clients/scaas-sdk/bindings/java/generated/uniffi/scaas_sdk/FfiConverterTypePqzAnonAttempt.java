package uniffi.scaas_sdk;


public enum FfiConverterTypePqzAnonAttempt implements FfiConverterRustBuffer<PqzAnonAttempt> {
  INSTANCE;

  @Override
  public PqzAnonAttempt read(java.nio.ByteBuffer buf) {
    return new PqzAnonAttempt(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterTypeOpState.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterOptionalLong.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PqzAnonAttempt value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.op()) +
            FfiConverterString.INSTANCE.allocationSize(value.entry()) +
            FfiConverterTypeOpState.INSTANCE.allocationSize(value.state()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.relayer()) +
            FfiConverterString.INSTANCE.allocationSize(value.fee()) +
            FfiConverterOptionalLong.INSTANCE.allocationSize(value.validUntilBlock()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.job()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.jobReason()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.amount()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.change())
      );
  }

  @Override
  public void write(PqzAnonAttempt value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.op(), buf);
      FfiConverterString.INSTANCE.write(value.entry(), buf);
      FfiConverterTypeOpState.INSTANCE.write(value.state(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.relayer(), buf);
      FfiConverterString.INSTANCE.write(value.fee(), buf);
      FfiConverterOptionalLong.INSTANCE.write(value.validUntilBlock(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.job(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.jobReason(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.amount(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.change(), buf);
  }
}



