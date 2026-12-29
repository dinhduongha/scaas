package uniffi.scaas_sdk;


public enum FfiConverterTypePqzAnonDelivery implements FfiConverterRustBuffer<PqzAnonDelivery> {
  INSTANCE;

  @Override
  public PqzAnonDelivery read(java.nio.ByteBuffer buf) {
    return new PqzAnonDelivery(
      FfiConverterByte.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PqzAnonDelivery value) {
      return (
            FfiConverterByte.INSTANCE.allocationSize(value.kemScheme()) +
            FfiConverterString.INSTANCE.allocationSize(value.kemCt()) +
            FfiConverterString.INSTANCE.allocationSize(value.sealedNote()) +
            FfiConverterString.INSTANCE.allocationSize(value.creatorMemo())
      );
  }

  @Override
  public void write(PqzAnonDelivery value, java.nio.ByteBuffer buf) {
      FfiConverterByte.INSTANCE.write(value.kemScheme(), buf);
      FfiConverterString.INSTANCE.write(value.kemCt(), buf);
      FfiConverterString.INSTANCE.write(value.sealedNote(), buf);
      FfiConverterString.INSTANCE.write(value.creatorMemo(), buf);
  }
}



