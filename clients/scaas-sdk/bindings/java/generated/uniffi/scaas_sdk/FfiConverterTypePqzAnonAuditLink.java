package uniffi.scaas_sdk;


public enum FfiConverterTypePqzAnonAuditLink implements FfiConverterRustBuffer<PqzAnonAuditLink> {
    INSTANCE;

    @Override
    public PqzAnonAuditLink read(java.nio.ByteBuffer buf) {
      return switch (buf.getInt()) {
        case 1 -> new PqzAnonAuditLink.Deposit(FfiConverterLong.INSTANCE.read(buf),
          FfiConverterBoolean.INSTANCE.read(buf)
          );
        case 2 -> new PqzAnonAuditLink.Absent();
        case 3 -> new PqzAnonAuditLink.Pending();
        case 4 -> new PqzAnonAuditLink.NotThisKey();
        case 5 -> new PqzAnonAuditLink.HistoryUnavailable();
        case 6 -> new PqzAnonAuditLink.Mismatched();
        case 7 -> new PqzAnonAuditLink.LandedProofRefused(FfiConverterString.INSTANCE.read(buf),
          FfiConverterString.INSTANCE.read(buf),
          FfiConverterString.INSTANCE.read(buf),
          FfiConverterInteger.INSTANCE.read(buf),
          FfiConverterString.INSTANCE.read(buf),
          FfiConverterLong.INSTANCE.read(buf)
          );
        case 8 -> new PqzAnonAuditLink.Refused();
        default ->
          throw new java.lang.RuntimeException("invalid enum value, something is very wrong!");
      };
    }

    @Override
    public long allocationSize(PqzAnonAuditLink value) {
        return switch (value) {
          case PqzAnonAuditLink.Deposit(var depositNo, var replacement) ->
            (4L
            + FfiConverterLong.INSTANCE.allocationSize(depositNo)
            + FfiConverterBoolean.INSTANCE.allocationSize(replacement));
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
          case PqzAnonAuditLink.LandedProofRefused(var proofHash, var statementHash, var verifier, var pqzVerifierEpoch, var tx, var block) ->
            (4L
            + FfiConverterString.INSTANCE.allocationSize(proofHash)
            + FfiConverterString.INSTANCE.allocationSize(statementHash)
            + FfiConverterString.INSTANCE.allocationSize(verifier)
            + FfiConverterInteger.INSTANCE.allocationSize(pqzVerifierEpoch)
            + FfiConverterString.INSTANCE.allocationSize(tx)
            + FfiConverterLong.INSTANCE.allocationSize(block));
          case PqzAnonAuditLink.Refused() ->
            (4L);
        };
    }

    @Override
    public void write(PqzAnonAuditLink value, java.nio.ByteBuffer buf) {
      switch (value) {
        case PqzAnonAuditLink.Deposit(var depositNo, var replacement) -> {
          buf.putInt(1);
          FfiConverterLong.INSTANCE.write(depositNo, buf);
          FfiConverterBoolean.INSTANCE.write(replacement, buf);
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
        case PqzAnonAuditLink.LandedProofRefused(var proofHash, var statementHash, var verifier, var pqzVerifierEpoch, var tx, var block) -> {
          buf.putInt(7);
          FfiConverterString.INSTANCE.write(proofHash, buf);
          FfiConverterString.INSTANCE.write(statementHash, buf);
          FfiConverterString.INSTANCE.write(verifier, buf);
          FfiConverterInteger.INSTANCE.write(pqzVerifierEpoch, buf);
          FfiConverterString.INSTANCE.write(tx, buf);
          FfiConverterLong.INSTANCE.write(block, buf);
        }
        case PqzAnonAuditLink.Refused() -> {
          buf.putInt(8);
        }
      };
    }
}





