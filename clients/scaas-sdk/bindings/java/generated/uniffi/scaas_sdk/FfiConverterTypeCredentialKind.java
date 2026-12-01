package uniffi.scaas_sdk;


public enum FfiConverterTypeCredentialKind implements FfiConverterRustBuffer<CredentialKind> {
    INSTANCE;

    @Override
    public CredentialKind read(java.nio.ByteBuffer buf) {
      return switch (buf.getInt()) {
        case 1 -> new CredentialKind.Bearer();
        case 2 -> new CredentialKind.Hmac();
        case 3 -> new CredentialKind.Header(FfiConverterString.INSTANCE.read(buf)
          );
        default ->
          throw new java.lang.RuntimeException("invalid enum value, something is very wrong!");
      };
    }

    @Override
    public long allocationSize(CredentialKind value) {
        return switch (value) {
          case CredentialKind.Bearer() ->
            (4L);
          case CredentialKind.Hmac() ->
            (4L);
          case CredentialKind.Header(var v1) ->
            (4L
            + FfiConverterString.INSTANCE.allocationSize(v1));
        };
    }

    @Override
    public void write(CredentialKind value, java.nio.ByteBuffer buf) {
      switch (value) {
        case CredentialKind.Bearer() -> {
          buf.putInt(1);
        }
        case CredentialKind.Hmac() -> {
          buf.putInt(2);
        }
        case CredentialKind.Header(var v1) -> {
          buf.putInt(3);
          FfiConverterString.INSTANCE.write(v1, buf);
        }
      };
    }
}





