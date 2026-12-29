package uniffi.scaas_sdk;


public enum FfiConverterTypePqzAnonWithdrawState implements FfiConverterRustBuffer<PqzAnonWithdrawState> {
  INSTANCE;

  @Override
  public PqzAnonWithdrawState read(java.nio.ByteBuffer buf) {
    return new PqzAnonWithdrawState(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterTypeOpState.INSTANCE.read(buf),
      FfiConverterSequenceString.INSTANCE.read(buf),
      FfiConverterSequenceTypePqzAnonAttempt.INSTANCE.read(buf),
      FfiConverterBoolean.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PqzAnonWithdrawState value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.group()) +
            FfiConverterTypeOpState.INSTANCE.allocationSize(value.state()) +
            FfiConverterSequenceString.INSTANCE.allocationSize(value.owes()) +
            FfiConverterSequenceTypePqzAnonAttempt.INSTANCE.allocationSize(value.attempts()) +
            FfiConverterBoolean.INSTANCE.allocationSize(value.dead())
      );
  }

  @Override
  public void write(PqzAnonWithdrawState value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.group(), buf);
      FfiConverterTypeOpState.INSTANCE.write(value.state(), buf);
      FfiConverterSequenceString.INSTANCE.write(value.owes(), buf);
      FfiConverterSequenceTypePqzAnonAttempt.INSTANCE.write(value.attempts(), buf);
      FfiConverterBoolean.INSTANCE.write(value.dead(), buf);
  }
}



