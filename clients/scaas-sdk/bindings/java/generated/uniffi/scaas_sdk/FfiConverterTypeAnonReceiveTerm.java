package uniffi.scaas_sdk;


public enum FfiConverterTypeAnonReceiveTerm implements FfiConverterRustBuffer<AnonReceiveTerm> {
    INSTANCE;

    @Override
    public AnonReceiveTerm read(java.nio.ByteBuffer buf) {
      return switch (buf.getInt()) {
        case 1 -> new AnonReceiveTerm.Dedicated(FfiConverterLong.INSTANCE.read(buf),
          FfiConverterSequenceTypeAnonDedication.INSTANCE.read(buf)
          );
        case 2 -> new AnonReceiveTerm.KeyUnnamed();
        case 3 -> new AnonReceiveTerm.AnyoneMayLand();
        case 4 -> new AnonReceiveTerm.Notice(FfiConverterTypeAnonPaymentNotice.INSTANCE.read(buf)
          );
        default ->
          throw new java.lang.RuntimeException("invalid enum value, something is very wrong!");
      };
    }

    @Override
    public long allocationSize(AnonReceiveTerm value) {
        return switch (value) {
          case AnonReceiveTerm.Dedicated(var version, var tokens) ->
            (4L
            + FfiConverterLong.INSTANCE.allocationSize(version)
            + FfiConverterSequenceTypeAnonDedication.INSTANCE.allocationSize(tokens));
          case AnonReceiveTerm.KeyUnnamed() ->
            (4L);
          case AnonReceiveTerm.AnyoneMayLand() ->
            (4L);
          case AnonReceiveTerm.Notice(var v1) ->
            (4L
            + FfiConverterTypeAnonPaymentNotice.INSTANCE.allocationSize(v1));
        };
    }

    @Override
    public void write(AnonReceiveTerm value, java.nio.ByteBuffer buf) {
      switch (value) {
        case AnonReceiveTerm.Dedicated(var version, var tokens) -> {
          buf.putInt(1);
          FfiConverterLong.INSTANCE.write(version, buf);
          FfiConverterSequenceTypeAnonDedication.INSTANCE.write(tokens, buf);
        }
        case AnonReceiveTerm.KeyUnnamed() -> {
          buf.putInt(2);
        }
        case AnonReceiveTerm.AnyoneMayLand() -> {
          buf.putInt(3);
        }
        case AnonReceiveTerm.Notice(var v1) -> {
          buf.putInt(4);
          FfiConverterTypeAnonPaymentNotice.INSTANCE.write(v1, buf);
        }
      };
    }
}




