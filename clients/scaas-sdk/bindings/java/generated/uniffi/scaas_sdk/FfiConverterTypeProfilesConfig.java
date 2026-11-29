package uniffi.scaas_sdk;


public enum FfiConverterTypeProfilesConfig implements FfiConverterRustBuffer<ProfilesConfig> {
  INSTANCE;

  @Override
  public ProfilesConfig read(java.nio.ByteBuffer buf) {
    return new ProfilesConfig(
      FfiConverterInteger.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterTypeLimits.INSTANCE.read(buf),
      FfiConverterInteger.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(ProfilesConfig value) {
      return (
            FfiConverterInteger.INSTANCE.allocationSize(value.expectApi()) +
            FfiConverterLong.INSTANCE.allocationSize(value.needFeatures()) +
            FfiConverterString.INSTANCE.allocationSize(value.root()) +
            FfiConverterTypeLimits.INSTANCE.allocationSize(value.limits()) +
            FfiConverterInteger.INSTANCE.allocationSize(value.kdfMaxKib())
      );
  }

  @Override
  public void write(ProfilesConfig value, java.nio.ByteBuffer buf) {
      FfiConverterInteger.INSTANCE.write(value.expectApi(), buf);
      FfiConverterLong.INSTANCE.write(value.needFeatures(), buf);
      FfiConverterString.INSTANCE.write(value.root(), buf);
      FfiConverterTypeLimits.INSTANCE.write(value.limits(), buf);
      FfiConverterInteger.INSTANCE.write(value.kdfMaxKib(), buf);
  }
}



