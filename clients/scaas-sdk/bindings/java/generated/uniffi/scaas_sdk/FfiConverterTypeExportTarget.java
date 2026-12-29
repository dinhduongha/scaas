package uniffi.scaas_sdk;


public enum FfiConverterTypeExportTarget implements FfiConverterRustBuffer<ExportTarget> {
    INSTANCE;

    @Override
    public ExportTarget read(java.nio.ByteBuffer buf) {
      return switch (buf.getInt()) {
        case 1 -> new ExportTarget.Path(FfiConverterString.INSTANCE.read(buf)
          );
        default ->
          throw new java.lang.RuntimeException("invalid enum value, something is very wrong!");
      };
    }

    @Override
    public long allocationSize(ExportTarget value) {
        return switch (value) {
          case ExportTarget.Path(var v1) ->
            (4L
            + FfiConverterString.INSTANCE.allocationSize(v1));
        };
    }

    @Override
    public void write(ExportTarget value, java.nio.ByteBuffer buf) {
      switch (value) {
        case ExportTarget.Path(var v1) -> {
          buf.putInt(1);
          FfiConverterString.INSTANCE.write(v1, buf);
        }
      };
    }
}





