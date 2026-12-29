package uniffi.scaas_sdk;


public enum FfiConverterTypeZetherAnonNoteRef implements FfiConverterRustBuffer<ZetherAnonNoteRef> {
    INSTANCE;

    @Override
    public ZetherAnonNoteRef read(java.nio.ByteBuffer buf) {
      return switch (buf.getInt()) {
        case 1 -> new ZetherAnonNoteRef.Root(FfiConverterLong.INSTANCE.read(buf)
          );
        case 2 -> new ZetherAnonNoteRef.Label(FfiConverterString.INSTANCE.read(buf)
          );
        default ->
          throw new java.lang.RuntimeException("invalid enum value, something is very wrong!");
      };
    }

    @Override
    public long allocationSize(ZetherAnonNoteRef value) {
        return switch (value) {
          case ZetherAnonNoteRef.Root(var root) ->
            (4L
            + FfiConverterLong.INSTANCE.allocationSize(root));
          case ZetherAnonNoteRef.Label(var label) ->
            (4L
            + FfiConverterString.INSTANCE.allocationSize(label));
        };
    }

    @Override
    public void write(ZetherAnonNoteRef value, java.nio.ByteBuffer buf) {
      switch (value) {
        case ZetherAnonNoteRef.Root(var root) -> {
          buf.putInt(1);
          FfiConverterLong.INSTANCE.write(root, buf);
        }
        case ZetherAnonNoteRef.Label(var label) -> {
          buf.putInt(2);
          FfiConverterString.INSTANCE.write(label, buf);
        }
      };
    }
}





