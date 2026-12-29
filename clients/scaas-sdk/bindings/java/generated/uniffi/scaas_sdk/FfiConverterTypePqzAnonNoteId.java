package uniffi.scaas_sdk;


public enum FfiConverterTypePqzAnonNoteId implements FfiConverterRustBuffer<PqzAnonNoteId> {
    INSTANCE;

    @Override
    public PqzAnonNoteId read(java.nio.ByteBuffer buf) {
      return switch (buf.getInt()) {
        case 1 -> new PqzAnonNoteId.Deposit(FfiConverterLong.INSTANCE.read(buf)
          );
        case 2 -> new PqzAnonNoteId.Leaf(FfiConverterInteger.INSTANCE.read(buf)
          );
        default ->
          throw new java.lang.RuntimeException("invalid enum value, something is very wrong!");
      };
    }

    @Override
    public long allocationSize(PqzAnonNoteId value) {
        return switch (value) {
          case PqzAnonNoteId.Deposit(var depositNo) ->
            (4L
            + FfiConverterLong.INSTANCE.allocationSize(depositNo));
          case PqzAnonNoteId.Leaf(var index) ->
            (4L
            + FfiConverterInteger.INSTANCE.allocationSize(index));
        };
    }

    @Override
    public void write(PqzAnonNoteId value, java.nio.ByteBuffer buf) {
      switch (value) {
        case PqzAnonNoteId.Deposit(var depositNo) -> {
          buf.putInt(1);
          FfiConverterLong.INSTANCE.write(depositNo, buf);
        }
        case PqzAnonNoteId.Leaf(var index) -> {
          buf.putInt(2);
          FfiConverterInteger.INSTANCE.write(index, buf);
        }
      };
    }
}





