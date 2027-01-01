package uniffi.scaas_sdk;


public enum FfiConverterTypePqzSecondAuditorPlace implements FfiConverterRustBuffer<PqzSecondAuditorPlace> {
  INSTANCE;

  @Override
  public PqzSecondAuditorPlace read(java.nio.ByteBuffer buf) {
    return new PqzSecondAuditorPlace(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterSequenceString.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(PqzSecondAuditorPlace value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.chain()) +
            FfiConverterString.INSTANCE.allocationSize(value.chainUid()) +
            FfiConverterString.INSTANCE.allocationSize(value.token()) +
            FfiConverterString.INSTANCE.allocationSize(value.entryRef()) +
            FfiConverterLong.INSTANCE.allocationSize(value.landedBlock()) +
            FfiConverterLong.INSTANCE.allocationSize(value.block()) +
            FfiConverterString.INSTANCE.allocationSize(value.blockHash()) +
            FfiConverterSequenceString.INSTANCE.allocationSize(value.sources())
      );
  }

  @Override
  public void write(PqzSecondAuditorPlace value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.chain(), buf);
      FfiConverterString.INSTANCE.write(value.chainUid(), buf);
      FfiConverterString.INSTANCE.write(value.token(), buf);
      FfiConverterString.INSTANCE.write(value.entryRef(), buf);
      FfiConverterLong.INSTANCE.write(value.landedBlock(), buf);
      FfiConverterLong.INSTANCE.write(value.block(), buf);
      FfiConverterString.INSTANCE.write(value.blockHash(), buf);
      FfiConverterSequenceString.INSTANCE.write(value.sources(), buf);
  }
}



