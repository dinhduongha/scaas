package uniffi.scaas_sdk;


public enum FfiConverterTypeLimits implements FfiConverterRustBuffer<Limits> {
  INSTANCE;

  @Override
  public Limits read(java.nio.ByteBuffer buf) {
    return new Limits(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterOptionalLong.INSTANCE.read(buf),
      FfiConverterOptionalLong.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterInteger.INSTANCE.read(buf),
      FfiConverterInteger.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterInteger.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterSequenceTypeNativeCap.INSTANCE.read(buf),
      FfiConverterInt64Array.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(Limits value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.maxFeePerGas()) +
            FfiConverterOptionalLong.INSTANCE.allocationSize(value.maxGas()) +
            FfiConverterOptionalLong.INSTANCE.allocationSize(value.maxRegularGas()) +
            FfiConverterString.INSTANCE.allocationSize(value.maxCost()) +
            FfiConverterLong.INSTANCE.allocationSize(value.watchPollMs()) +
            FfiConverterInteger.INSTANCE.allocationSize(value.maxWatch()) +
            FfiConverterInteger.INSTANCE.allocationSize(value.maxConcurrentHeavy()) +
            FfiConverterLong.INSTANCE.allocationSize(value.maxValidSecs()) +
            FfiConverterInteger.INSTANCE.allocationSize(value.eventQueue()) +
            FfiConverterLong.INSTANCE.allocationSize(value.stateRetentionSecs()) +
            FfiConverterSequenceTypeNativeCap.INSTANCE.allocationSize(value.maxNativeCost()) +
            FfiConverterInt64Array.INSTANCE.allocationSize(value.poolValidBlocks()) +
            FfiConverterLong.INSTANCE.allocationSize(value.verdictMarginSecs())
      );
  }

  @Override
  public void write(Limits value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.maxFeePerGas(), buf);
      FfiConverterOptionalLong.INSTANCE.write(value.maxGas(), buf);
      FfiConverterOptionalLong.INSTANCE.write(value.maxRegularGas(), buf);
      FfiConverterString.INSTANCE.write(value.maxCost(), buf);
      FfiConverterLong.INSTANCE.write(value.watchPollMs(), buf);
      FfiConverterInteger.INSTANCE.write(value.maxWatch(), buf);
      FfiConverterInteger.INSTANCE.write(value.maxConcurrentHeavy(), buf);
      FfiConverterLong.INSTANCE.write(value.maxValidSecs(), buf);
      FfiConverterInteger.INSTANCE.write(value.eventQueue(), buf);
      FfiConverterLong.INSTANCE.write(value.stateRetentionSecs(), buf);
      FfiConverterSequenceTypeNativeCap.INSTANCE.write(value.maxNativeCost(), buf);
      FfiConverterInt64Array.INSTANCE.write(value.poolValidBlocks(), buf);
      FfiConverterLong.INSTANCE.write(value.verdictMarginSecs(), buf);
  }
}



