package uniffi.scaas_sdk;


public enum FfiConverterTypePqzAnonLinkAgain implements FfiConverterRustBuffer<PqzAnonLinkAgain> {
    INSTANCE;

    @Override
    public PqzAnonLinkAgain read(java.nio.ByteBuffer buf) {
      return switch (buf.getInt()) {
        case 1 -> new PqzAnonLinkAgain.Waits();
        case 2 -> new PqzAnonLinkAgain.Ready(FfiConverterTypePqzAnonLinkReview.INSTANCE.read(buf)
          );
        default ->
          throw new java.lang.RuntimeException("invalid enum value, something is very wrong!");
      };
    }

    @Override
    public long allocationSize(PqzAnonLinkAgain value) {
        return switch (value) {
          case PqzAnonLinkAgain.Waits() ->
            (4L);
          case PqzAnonLinkAgain.Ready(var review) ->
            (4L
            + FfiConverterTypePqzAnonLinkReview.INSTANCE.allocationSize(review));
        };
    }

    @Override
    public void write(PqzAnonLinkAgain value, java.nio.ByteBuffer buf) {
      switch (value) {
        case PqzAnonLinkAgain.Waits() -> {
          buf.putInt(1);
        }
        case PqzAnonLinkAgain.Ready(var review) -> {
          buf.putInt(2);
          FfiConverterTypePqzAnonLinkReview.INSTANCE.write(review, buf);
        }
      };
    }
}





