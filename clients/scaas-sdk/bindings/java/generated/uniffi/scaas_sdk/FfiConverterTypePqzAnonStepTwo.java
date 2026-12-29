package uniffi.scaas_sdk;


public enum FfiConverterTypePqzAnonStepTwo implements FfiConverterRustBuffer<PqzAnonStepTwo> {
    INSTANCE;

    @Override
    public PqzAnonStepTwo read(java.nio.ByteBuffer buf) {
      return switch (buf.getInt()) {
        case 1 -> new PqzAnonStepTwo.Landed();
        case 2 -> new PqzAnonStepTwo.Waits(FfiConverterOptionalString.INSTANCE.read(buf)
          );
        case 3 -> new PqzAnonStepTwo.Ready(FfiConverterTypePrepared.INSTANCE.read(buf)
          );
        default ->
          throw new java.lang.RuntimeException("invalid enum value, something is very wrong!");
      };
    }

    @Override
    public long allocationSize(PqzAnonStepTwo value) {
        return switch (value) {
          case PqzAnonStepTwo.Landed() ->
            (4L);
          case PqzAnonStepTwo.Waits(var op) ->
            (4L
            + FfiConverterOptionalString.INSTANCE.allocationSize(op));
          case PqzAnonStepTwo.Ready(var prepared) ->
            (4L
            + FfiConverterTypePrepared.INSTANCE.allocationSize(prepared));
        };
    }

    @Override
    public void write(PqzAnonStepTwo value, java.nio.ByteBuffer buf) {
      switch (value) {
        case PqzAnonStepTwo.Landed() -> {
          buf.putInt(1);
        }
        case PqzAnonStepTwo.Waits(var op) -> {
          buf.putInt(2);
          FfiConverterOptionalString.INSTANCE.write(op, buf);
        }
        case PqzAnonStepTwo.Ready(var prepared) -> {
          buf.putInt(3);
          FfiConverterTypePrepared.INSTANCE.write(prepared, buf);
        }
      };
    }
}





