package uniffi.scaas_sdk;


public enum FfiConverterTypeCaps implements FfiConverterRustBuffer<Caps> {
  INSTANCE;

  @Override
  public Caps read(java.nio.ByteBuffer buf) {
    return new Caps(
      FfiConverterOptionalString.INSTANCE.read(buf),
      FfiConverterOptionalLong.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(Caps value) {
      return (
            FfiConverterOptionalString.INSTANCE.allocationSize(value.maxFeePerGas()) +
            FfiConverterOptionalLong.INSTANCE.allocationSize(value.maxGas()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.maxCost())
      );
  }

  @Override
  public void write(Caps value, java.nio.ByteBuffer buf) {
      FfiConverterOptionalString.INSTANCE.write(value.maxFeePerGas(), buf);
      FfiConverterOptionalLong.INSTANCE.write(value.maxGas(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.maxCost(), buf);
  }
}



