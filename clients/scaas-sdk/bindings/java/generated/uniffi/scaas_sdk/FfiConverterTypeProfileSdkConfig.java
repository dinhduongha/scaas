package uniffi.scaas_sdk;


public enum FfiConverterTypeProfileSdkConfig implements FfiConverterRustBuffer<ProfileSdkConfig> {
  INSTANCE;

  @Override
  public ProfileSdkConfig read(java.nio.ByteBuffer buf) {
    return new ProfileSdkConfig(
      FfiConverterSequenceTypeChainProfile.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf),
      FfiConverterSequenceTypeGasTable.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(ProfileSdkConfig value) {
      return (
            FfiConverterSequenceTypeChainProfile.INSTANCE.allocationSize(value.chainProfiles()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.rpId()) +
            FfiConverterSequenceTypeGasTable.INSTANCE.allocationSize(value.gasTables())
      );
  }

  @Override
  public void write(ProfileSdkConfig value, java.nio.ByteBuffer buf) {
      FfiConverterSequenceTypeChainProfile.INSTANCE.write(value.chainProfiles(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.rpId(), buf);
      FfiConverterSequenceTypeGasTable.INSTANCE.write(value.gasTables(), buf);
  }
}



