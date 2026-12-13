package uniffi.scaas_sdk;


public enum FfiConverterTypeProfileUnlock implements FfiConverterRustBuffer<ProfileUnlock> {
    INSTANCE;

    @Override
    public ProfileUnlock read(java.nio.ByteBuffer buf) {
      return switch (buf.getInt()) {
        case 1 -> new ProfileUnlock.Passphrase(FfiConverterTypeSecretBytes.INSTANCE.read(buf)
          );
        case 2 -> new ProfileUnlock.Platform();
        default ->
          throw new java.lang.RuntimeException("invalid enum value, something is very wrong!");
      };
    }

    @Override
    public long allocationSize(ProfileUnlock value) {
        return switch (value) {
          case ProfileUnlock.Passphrase(var v1) ->
            (4L
            + FfiConverterTypeSecretBytes.INSTANCE.allocationSize(v1));
          case ProfileUnlock.Platform() ->
            (4L);
        };
    }

    @Override
    public void write(ProfileUnlock value, java.nio.ByteBuffer buf) {
      switch (value) {
        case ProfileUnlock.Passphrase(var v1) -> {
          buf.putInt(1);
          FfiConverterTypeSecretBytes.INSTANCE.write(v1, buf);
        }
        case ProfileUnlock.Platform() -> {
          buf.putInt(2);
        }
      };
    }
}





