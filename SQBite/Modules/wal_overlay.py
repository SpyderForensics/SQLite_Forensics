import io
import struct


def build_db_with_wal(db_path, wal_path):
    """
    Returns an in-memory copy of the main database with the committed WAL
    frames applied (the same result as a checkpoint), as a file-like object.

    Tables created after the last checkpoint only exist in the WAL, so the
    sqlite_master schema must be read from this combined view to find their
    names, root pages and column definitions.
    """
    with open(db_path, "rb") as f:
        db_bytes = bytearray(f.read())

    if not wal_path:
        return io.BytesIO(bytes(db_bytes))

    with open(wal_path, "rb") as f:
        wal = f.read()

    if len(wal) < 32 or struct.unpack(">I", wal[0:4])[0] not in (0x377F0682, 0x377F0683):
        return io.BytesIO(bytes(db_bytes))

    page_size = struct.unpack(">I", wal[8:12])[0]
    if page_size == 1:
        page_size = 65536
    salt = wal[16:24]
    frame_size = 24 + page_size

    # Collect frames from the current WAL session, applying a transaction
    # only once its commit frame (non-zero database size) is reached.
    pending = []
    committed_size = None
    offset = 32
    while offset + frame_size <= len(wal):
        frame_header = wal[offset:offset + 24]
        if frame_header[8:16] != salt:  # Frame left over from an earlier WAL session
            break
        page_number = struct.unpack(">I", frame_header[0:4])[0]
        db_size = struct.unpack(">I", frame_header[4:8])[0]
        pending.append((page_number, offset + 24))
        if db_size:
            for pn, data_offset in pending:
                start = (pn - 1) * page_size
                if len(db_bytes) < start + page_size:
                    db_bytes.extend(b"\x00" * (start + page_size - len(db_bytes)))
                db_bytes[start:start + page_size] = wal[data_offset:data_offset + page_size]
            pending = []
            committed_size = db_size
        offset += frame_size

    if committed_size:
        del db_bytes[committed_size * page_size:]

    return io.BytesIO(bytes(db_bytes))
