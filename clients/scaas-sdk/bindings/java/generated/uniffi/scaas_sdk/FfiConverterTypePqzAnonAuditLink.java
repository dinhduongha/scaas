package uniffi.scaas_sdk;


public enum FfiConverterTypePqzAnonAuditLink implements FfiConverterRustBuffer<PqzAnonAuditLink> {
    INSTANCE;

    @Override
    public PqzAnonAuditLink read(java.nio.ByteBuffer buf) {
      return switch (buf.getInt()) {
        case 1 -> new PqzAnonAuditLink.Deposit(FfiConverterLong.INSTANCE.read(buf)
          );
        case 2 -> new PqzAnonAuditLink.Absent();
        case 3 -> new PqzAnonAuditLink.Pending();
        case 4 -> new PqzAnonAuditLink.NotThisKey();
        case 5 -> new PqzAnonAuditLink.HistoryUnavailable();
        case 6 -> new PqzAnonAuditLink.Mismatched();
        case 7 -> new PqzAnonAuditLink.LandedProofRefused();
        case 8 -> new PqzAnonAuditLink.Refused();
        default ->
          throw new java.lang.RuntimeException("invalid enum value, something is very wrong!");
      };
    }

    @Override
    public long allocationSize(PqzAnonAuditLink value) {
        return switch (value) {
          case PqzAnonAuditLink.Deposit(var depositNo) ->
            (4L
            + FfiConverterLong.INSTANCE.allocationSize(depositNo));
          case PqzAnonAuditLink.Absent() ->
            (4L);
          case PqzAnonAuditLink.Pending() ->
            (4L);
          case PqzAnonAuditLink.NotThisKey() ->
            (4L);
          case PqzAnonAuditLink.HistoryUnavailable() ->
            (4L);
          case PqzAnonAuditLink.Mismatched() ->
            (4L);
          case PqzAnonAuditLink.LandedProofRefused() ->
            (4L);
          case PqzAnonAuditLink.Refused() ->
            (4L);
        };
    }

    @Override
    public void write(PqzAnonAuditLink value, java.nio.ByteBuffer buf) {
      switch (value) {
        case PqzAnonAuditLink.Deposit(var depositNo) -> {
          buf.putInt(1);
          FfiConverterLong.INSTANCE.write(depositNo, buf);
        }
        case PqzAnonAuditLink.Absent() -> {
          buf.putInt(2);
        }
        case PqzAnonAuditLink.Pending() -> {
          buf.putInt(3);
        }
        case PqzAnonAuditLink.NotThisKey() -> {
          buf.putInt(4);
        }
        case PqzAnonAuditLink.HistoryUnavailable() -> {
          buf.putInt(5);
        }
        case PqzAnonAuditLink.Mismatched() -> {
          buf.putInt(6);
        }
        case PqzAnonAuditLink.LandedProofRefused() -> {
          buf.putInt(7);
        }
        case PqzAnonAuditLink.Refused() -> {
          buf.putInt(8);
        }
      };
    }
}





