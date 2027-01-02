package uniffi.scaas_sdk;


public enum FfiConverterTypePqzSecondAuditorDisclosure implements FfiConverterRustBuffer<PqzSecondAuditorDisclosure> {
  INSTANCE;

  @Override
  public PqzSecondAuditorDisclosure read(java.nio.ByteBuffer buf) {
    return new PqzSecondAuditorDisclosure(
      FfiConverterTypePqzSecondAuditorPlace.INSTANCE.read(buf),
      FfiConverterInteger.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterByte.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PqzSecondAuditorDisclosure value) {
      return (
            FfiConverterTypePqzSecondAuditorPlace.INSTANCE.allocationSize(value.place()) +
            FfiConverterInteger.INSTANCE.allocationSize(value.index()) +
            FfiConverterString.INSTANCE.allocationSize(value.amount()) +
            FfiConverterByte.INSTANCE.allocationSize(value.kind()) +
            FfiConverterLong.INSTANCE.allocationSize(value.keyVersion()) +
            FfiConverterString.INSTANCE.allocationSize(value.opening())
      );
  }

  @Override
  public void write(PqzSecondAuditorDisclosure value, java.nio.ByteBuffer buf) {
      FfiConverterTypePqzSecondAuditorPlace.INSTANCE.write(value.place(), buf);
      FfiConverterInteger.INSTANCE.write(value.index(), buf);
      FfiConverterString.INSTANCE.write(value.amount(), buf);
      FfiConverterByte.INSTANCE.write(value.kind(), buf);
      FfiConverterLong.INSTANCE.write(value.keyVersion(), buf);
      FfiConverterString.INSTANCE.write(value.opening(), buf);
  }
}



