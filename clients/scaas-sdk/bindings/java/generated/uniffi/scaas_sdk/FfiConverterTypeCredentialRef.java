package uniffi.scaas_sdk;


public enum FfiConverterTypeCredentialRef implements FfiConverterRustBuffer<CredentialRef> {
  INSTANCE;

  @Override
  public CredentialRef read(java.nio.ByteBuffer buf) {
    return new CredentialRef(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterTypeEndpointList.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterTypeCredentialKind.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf),
      FfiConverterOptionalString.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(CredentialRef value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.chainProfile()) +
            FfiConverterTypeEndpointList.INSTANCE.allocationSize(value.list()) +
            FfiConverterString.INSTANCE.allocationSize(value.label()) +
            FfiConverterTypeCredentialKind.INSTANCE.allocationSize(value.kind()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.file()) +
            FfiConverterOptionalString.INSTANCE.allocationSize(value.env())
      );
  }

  @Override
  public void write(CredentialRef value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.chainProfile(), buf);
      FfiConverterTypeEndpointList.INSTANCE.write(value.list(), buf);
      FfiConverterString.INSTANCE.write(value.label(), buf);
      FfiConverterTypeCredentialKind.INSTANCE.write(value.kind(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.file(), buf);
      FfiConverterOptionalString.INSTANCE.write(value.env(), buf);
  }
}



