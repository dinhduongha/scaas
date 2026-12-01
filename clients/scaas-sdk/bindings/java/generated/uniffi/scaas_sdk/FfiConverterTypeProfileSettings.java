package uniffi.scaas_sdk;


public enum FfiConverterTypeProfileSettings implements FfiConverterRustBuffer<ProfileSettings> {
  INSTANCE;

  @Override
  public ProfileSettings read(java.nio.ByteBuffer buf) {
    return new ProfileSettings(
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterTypeChainSettingsMap.INSTANCE.read(buf),
      FfiConverterTypeCaps.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf),
      FfiConverterOptionalLong.INSTANCE.read(buf),
      FfiConverterBoolean.INSTANCE.read(buf),
      FfiConverterSequenceTypeCredentialRef.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(ProfileSettings value) {
      return (
            FfiConverterLong.INSTANCE.allocationSize(value.rev()) +
            FfiConverterTypeChainSettingsMap.INSTANCE.allocationSize(value.chains()) +
            FfiConverterTypeCaps.INSTANCE.allocationSize(value.caps()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.defaultChain()) +
            FfiConverterOptionalLong.INSTANCE.allocationSize(value.idleLockS()) +
            FfiConverterBoolean.INSTANCE.allocationSize(value.clipboard()) +
            FfiConverterSequenceTypeCredentialRef.INSTANCE.allocationSize(value.credentials())
      );
  }

  @Override
  public void write(ProfileSettings value, java.nio.ByteBuffer buf) {
      FfiConverterLong.INSTANCE.write(value.rev(), buf);
      FfiConverterTypeChainSettingsMap.INSTANCE.write(value.chains(), buf);
      FfiConverterTypeCaps.INSTANCE.write(value.caps(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.defaultChain(), buf);
      FfiConverterOptionalLong.INSTANCE.write(value.idleLockS(), buf);
      FfiConverterBoolean.INSTANCE.write(value.clipboard(), buf);
      FfiConverterSequenceTypeCredentialRef.INSTANCE.write(value.credentials(), buf);
  }
}



