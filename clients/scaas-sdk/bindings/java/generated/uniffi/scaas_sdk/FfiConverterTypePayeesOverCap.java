package uniffi.scaas_sdk;


public enum FfiConverterTypePayeesOverCap implements FfiConverterRustBuffer<PayeesOverCap> {
  INSTANCE;

  @Override
  public PayeesOverCap read(java.nio.ByteBuffer buf) {
    return new PayeesOverCap(
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PayeesOverCap value) {
      return (
            FfiConverterLong.INSTANCE.allocationSize(value.payees()) +
            FfiConverterLong.INSTANCE.allocationSize(value.cap())
      );
  }

  @Override
  public void write(PayeesOverCap value, java.nio.ByteBuffer buf) {
      FfiConverterLong.INSTANCE.write(value.payees(), buf);
      FfiConverterLong.INSTANCE.write(value.cap(), buf);
  }
}



