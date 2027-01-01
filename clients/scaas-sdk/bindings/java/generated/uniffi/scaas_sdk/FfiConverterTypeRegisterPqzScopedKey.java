package uniffi.scaas_sdk;


public enum FfiConverterTypeRegisterPqzScopedKey implements FfiConverterRustBuffer<RegisterPqzScopedKey> {
  INSTANCE;

  @Override
  public RegisterPqzScopedKey read(java.nio.ByteBuffer buf) {
    return new RegisterPqzScopedKey(
      FfiConverterTypeKeyRef.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf),
      FfiConverterLong.INSTANCE.read(buf),
      FfiConverterOptionalTypeSubmitPath.INSTANCE.read(buf),
      FfiConverterOptionalTypeAcceptPqzTokenKeyExposure.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(RegisterPqzScopedKey value) {
      return (
            FfiConverterTypeKeyRef.INSTANCE.allocationSize(value.signer()) +
            FfiConverterString.INSTANCE.allocationSize(value.chain()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.token()) +
            FfiConverterLong.INSTANCE.allocationSize(value.validUntilBlock()) +
            FfiConverterOptionalTypeSubmitPath.INSTANCE.allocationSize(value.path()) +
            FfiConverterOptionalTypeAcceptPqzTokenKeyExposure.INSTANCE.allocationSize(value.acceptTokenKeyExposure())
      );
  }

  @Override
  public void write(RegisterPqzScopedKey value, java.nio.ByteBuffer buf) {
      FfiConverterTypeKeyRef.INSTANCE.write(value.signer(), buf);
      FfiConverterString.INSTANCE.write(value.chain(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.token(), buf);
      FfiConverterLong.INSTANCE.write(value.validUntilBlock(), buf);
      FfiConverterOptionalTypeSubmitPath.INSTANCE.write(value.path(), buf);
      FfiConverterOptionalTypeAcceptPqzTokenKeyExposure.INSTANCE.write(value.acceptTokenKeyExposure(), buf);
  }
}



