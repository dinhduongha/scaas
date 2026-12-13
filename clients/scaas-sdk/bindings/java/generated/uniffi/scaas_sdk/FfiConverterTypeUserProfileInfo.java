package uniffi.scaas_sdk;


public enum FfiConverterTypeUserProfileInfo implements FfiConverterRustBuffer<UserProfileInfo> {
  INSTANCE;

  @Override
  public UserProfileInfo read(java.nio.ByteBuffer buf) {
    return new UserProfileInfo(
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterString.INSTANCE.read(buf),
      FfiConverterBoolean.INSTANCE.read(buf),
      FfiConverterBoolean.INSTANCE.read(buf)
    );
  }

  @Override
  public long allocationSize(UserProfileInfo value) {
      return (
            FfiConverterString.INSTANCE.allocationSize(value.id()) +
            FfiConverterString.INSTANCE.allocationSize(value.name()) +
            FfiConverterBoolean.INSTANCE.allocationSize(value._protected()) +
            FfiConverterBoolean.INSTANCE.allocationSize(value.hidden())
      );
  }

  @Override
  public void write(UserProfileInfo value, java.nio.ByteBuffer buf) {
      FfiConverterString.INSTANCE.write(value.id(), buf);
      FfiConverterString.INSTANCE.write(value.name(), buf);
      FfiConverterBoolean.INSTANCE.write(value._protected(), buf);
      FfiConverterBoolean.INSTANCE.write(value.hidden(), buf);
  }
}



