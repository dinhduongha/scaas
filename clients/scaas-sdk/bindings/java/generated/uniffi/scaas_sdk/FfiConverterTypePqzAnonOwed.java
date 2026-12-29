package uniffi.scaas_sdk;


public enum FfiConverterTypePqzAnonOwed implements FfiConverterRustBuffer<PqzAnonOwed> {
    INSTANCE;

    @Override
    public PqzAnonOwed read(java.nio.ByteBuffer buf) {
      return switch (buf.getInt()) {
        case 1 -> new PqzAnonOwed.Landed();
        case 2 -> new PqzAnonOwed.Waits();
        case 3 -> new PqzAnonOwed.FeeBelowEveryQuote(FfiConverterSequenceTypePqzAnonOwedExit.INSTANCE.read(buf)
          );
        case 4 -> new PqzAnonOwed.Ready(FfiConverterTypePrepared.INSTANCE.read(buf)
          );
        default ->
          throw new java.lang.RuntimeException("invalid enum value, something is very wrong!");
      };
    }

    @Override
    public long allocationSize(PqzAnonOwed value) {
        return switch (value) {
          case PqzAnonOwed.Landed() ->
            (4L);
          case PqzAnonOwed.Waits() ->
            (4L);
          case PqzAnonOwed.FeeBelowEveryQuote(var exits) ->
            (4L
            + FfiConverterSequenceTypePqzAnonOwedExit.INSTANCE.allocationSize(exits));
          case PqzAnonOwed.Ready(var prepared) ->
            (4L
            + FfiConverterTypePrepared.INSTANCE.allocationSize(prepared));
        };
    }

    @Override
    public void write(PqzAnonOwed value, java.nio.ByteBuffer buf) {
      switch (value) {
        case PqzAnonOwed.Landed() -> {
          buf.putInt(1);
        }
        case PqzAnonOwed.Waits() -> {
          buf.putInt(2);
        }
        case PqzAnonOwed.FeeBelowEveryQuote(var exits) -> {
          buf.putInt(3);
          FfiConverterSequenceTypePqzAnonOwedExit.INSTANCE.write(exits, buf);
        }
        case PqzAnonOwed.Ready(var prepared) -> {
          buf.putInt(4);
          FfiConverterTypePrepared.INSTANCE.write(prepared, buf);
        }
      };
    }
}





