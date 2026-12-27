package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherAnonWithdrawState implements FfiConverterRustBuffer<ZetherAnonWithdrawState> {
  INSTANCE;

  @Override
  public ZetherAnonWithdrawState read(java.nio.ByteBuffer buf) {
    return new ZetherAnonWithdrawState(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterTypeOpState.INSTANCE.read(buf),
      FfiConverterSequenceTypeZetherAnonAttempt.INSTANCE.read(buf),
      FfiConverterSequenceString.INSTANCE.read(buf),
      FfiConverterBoolean.INSTANCE.read(buf),
      FfiConverterBoolean.INSTANCE.read(buf),
      FfiConverterBoolean.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(ZetherAnonWithdrawState value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.group()) +
            FfiConverterTypeOpState.INSTANCE.allocationSize(value.state()) +
            FfiConverterSequenceTypeZetherAnonAttempt.INSTANCE.allocationSize(value.attempts()) +
            FfiConverterSequenceString.INSTANCE.allocationSize(value.landed()) +
            FfiConverterBoolean.INSTANCE.allocationSize(value.payoutProven()) +
            FfiConverterBoolean.INSTANCE.allocationSize(value.changeProven()) +
            FfiConverterBoolean.INSTANCE.allocationSize(value.dead())
      );
  }

  @Override
  public void write(ZetherAnonWithdrawState value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.group(), buf);
      FfiConverterTypeOpState.INSTANCE.write(value.state(), buf);
      FfiConverterSequenceTypeZetherAnonAttempt.INSTANCE.write(value.attempts(), buf);
      FfiConverterSequenceString.INSTANCE.write(value.landed(), buf);
      FfiConverterBoolean.INSTANCE.write(value.payoutProven(), buf);
      FfiConverterBoolean.INSTANCE.write(value.changeProven(), buf);
      FfiConverterBoolean.INSTANCE.write(value.dead(), buf);
  }
}



