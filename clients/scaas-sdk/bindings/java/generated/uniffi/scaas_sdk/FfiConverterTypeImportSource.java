package uniffi.scaas_sdk;


public enum FfiConverterTypeImportSource implements FfiConverterRustBuffer<ImportSource> {
    INSTANCE;

    @Override
    public ImportSource read(java.nio.ByteBuffer buf) {
      return switch (buf.getInt()) {
        case 1 -> new ImportSource.Path(FfiConverterString.INSTANCE.read(buf)
          );
        case 2 -> new ImportSource.Bytes(FfiConverterByteArray.INSTANCE.read(buf)
          );
        default ->
          throw new java.lang.RuntimeException("invalid enum value, something is very wrong!");
      };
    }

    @Override
    public long allocationSize(ImportSource value) {
        return switch (value) {
          case ImportSource.Path(var v1) ->
            (4L
            + FfiConverterString.INSTANCE.allocationSize(v1));
          case ImportSource.Bytes(var v1) ->
            (4L
            + FfiConverterByteArray.INSTANCE.allocationSize(v1));
        };
    }

    @Override
    public void write(ImportSource value, java.nio.ByteBuffer buf) {
      switch (value) {
        case ImportSource.Path(var v1) -> {
          buf.putInt(1);
          FfiConverterString.INSTANCE.write(v1, buf);
        }
        case ImportSource.Bytes(var v1) -> {
          buf.putInt(2);
          FfiConverterByteArray.INSTANCE.write(v1, buf);
        }
      };
    }
}





