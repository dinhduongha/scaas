package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherAnonAttempt implements FfiConverterRustBuffer<ZetherAnonAttempt> {
  INSTANCE;

  @Override
  public ZetherAnonAttempt read(java.nio.ByteBuffer buf) {
    return new ZetherAnonAttempt(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterTypeOpState.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(ZetherAnonAttempt value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.op()) +
            FfiConverterTypeOpState.INSTANCE.allocationSize(value.state()) +
            FfiConverterString.INSTANCE.allocationSize(value.relayer()) +
            FfiConverterString.INSTANCE.allocationSize(value.fee()) +
            FfiConverterLong.INSTANCE.allocationSize(value.validUntilBlock()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.job()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.jobReason()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.amount()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.change())
      );
  }

  @Override
  public void write(ZetherAnonAttempt value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.op(), buf);
      FfiConverterTypeOpState.INSTANCE.write(value.state(), buf);
      FfiConverterString.INSTANCE.write(value.relayer(), buf);
      FfiConverterString.INSTANCE.write(value.fee(), buf);
      FfiConverterLong.INSTANCE.write(value.validUntilBlock(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.job(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.jobReason(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.amount(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.change(), buf);
  }
}



