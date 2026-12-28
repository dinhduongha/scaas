package uniffi.scaas_sdk;


public enum FfiConverterTypeOrderRecord implements FfiConverterRustBuffer<OrderRecord> {
  INSTANCE;

  @Override
  public OrderRecord read(java.nio.ByteBuffer buf) {
    return new OrderRecord(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterBoolean.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(OrderRecord value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.subject()) +
            FfiConverterString.INSTANCE.allocationSize(value.beneficiary()) +
            FfiConverterLong.INSTANCE.allocationSize(value.freezeUntil()) +
            FfiConverterBoolean.INSTANCE.allocationSize(value.revoked()) +
            FfiConverterString.INSTANCE.allocationSize(value.maxAmount()) +
            FfiConverterString.INSTANCE.allocationSize(value.executed()) +
            FfiConverterString.INSTANCE.allocationSize(value.orderId()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.documentHash()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.reasonRef())
      );
  }

  @Override
  public void write(OrderRecord value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.subject(), buf);
      FfiConverterString.INSTANCE.write(value.beneficiary(), buf);
      FfiConverterLong.INSTANCE.write(value.freezeUntil(), buf);
      FfiConverterBoolean.INSTANCE.write(value.revoked(), buf);
      FfiConverterString.INSTANCE.write(value.maxAmount(), buf);
      FfiConverterString.INSTANCE.write(value.executed(), buf);
      FfiConverterString.INSTANCE.write(value.orderId(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.documentHash(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.reasonRef(), buf);
  }
}



