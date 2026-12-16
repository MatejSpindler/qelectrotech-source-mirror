"""Reads a WSCAD project (ELECTRIX/SUITE 6.x and later).

A WSCAD project is a folder:
- the database of the logical view WSCAD keeps for its reports: pages
  (Page), symbols with designator and position (Symbol), terminals (Pin),
  connections symbol/terminal -> symbol/terminal (Connection), potentials,
  cable cores, texts (String, Data). ELECTRIX keeps it in SQLite
  (Database/WSCAD6.db), older SUITE versions in Access/Jet
  (Database/WSCAD6.MDB): the same tables and columns in another file
  format, read with the package "access_parser";
- a file per page, <structure>_<name>.<no>.ws<kind> (wsELD = schematic,
  wsFLD fluid, wsTEC terminal diagram ...).

Page file (FORMAT_WSCAD.md): 4 bytes file mark, 4 bytes version, 4 bytes
unknown, 5 section entries of 19 bytes (used, index, kind, offset, length,
8 bytes unknown). Kind 2 (page) and 5 (info) are packed: 4 bytes version, 4 bytes
length, key length, IV length, key, IV, 3 check bytes, then AES-CBC
(PKCS7) over GZip. Key and IV are stored in the section itself. Unpacked:
4 bytes version + UTF-8 XML <WS><Solution><Project><File>.

Unpacking needs one of the Python packages "cryptography" or
"pycryptodome" for AES; everything else is the standard library.
"""
import os
import pathlib
import sqlite3
import struct
import xml.etree.ElementTree as ET
import zlib

# the largest unpacked page section: a page of a real project is a few MB
MAX_UNPACKED = 256 * 1024 * 1024

SECTION_PAGE, SECTION_INFO = 2, 5


class FormatError(ValueError):
    pass


def _aes_cbc_decrypt(key, iv, data):
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    except ImportError:
        try:
            from Crypto.Cipher import AES                # pycryptodome
        except ImportError:
            raise RuntimeError("reading WSCAD pages needs the Python package \"cryptography\" "
                               "(or \"pycryptodome\"): python -m pip install cryptography") from None
        raw = AES.new(key, AES.MODE_CBC, iv).decrypt(data)
    else:
        d = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
        raw = d.update(data) + d.finalize()
    n = raw[-1] if raw else 0
    if not 1 <= n <= 16 or raw[-n:] != bytes([n]) * n:
        raise FormatError("invalid padding (PKCS7)")
    return raw[:-n]


def unpack(section):
    """A packed section -> bytes (4 bytes version + content)."""
    if len(section) < 13:
        raise FormatError("packed section too short")
    kl, il = section[8], section[9]
    if kl not in (16, 24, 32) or il != 16:
        raise FormatError(f"unexpected key/IV length {kl}/{il}")
    key = section[10:10 + kl]
    iv = section[10 + kl:10 + kl + il]
    begin = 10 + kl + il + 3
    data = section[begin:]
    if not data or len(data) % 16:
        raise FormatError("encrypted data is not a whole number of blocks")
    try:
        unpacker = zlib.decompressobj(16 + zlib.MAX_WBITS)      # GZip
        out = unpacker.decompress(_aes_cbc_decrypt(key, iv, data), MAX_UNPACKED + 1)
    except zlib.error as e:
        raise FormatError(f"packed content is no GZip stream: {e}") from None
    if len(out) > MAX_UNPACKED or unpacker.unconsumed_tail:
        raise FormatError(f"packed content unpacks to more than {MAX_UNPACKED // (1024 * 1024)} MB")
    if not unpacker.eof:
        raise FormatError("packed content is no complete GZip stream")
    return out


def sections(path):
    """{kind: bytes} of the used sections of a page file, the packed ones
    unpacked already."""
    with open(path, "rb") as f:
        d = f.read()
    out = {}
    for i in range(5):
        e = d[12 + 19 * i:12 + 19 * (i + 1)]
        if len(e) < 19 or not e[0]:
            continue
        kind = e[2]
        offset, length = struct.unpack("<II", e[3:11])
        if offset + length > len(d):
            raise FormatError(f"section {kind} runs past the end of {os.path.basename(path)}")
        raw = d[offset:offset + length]
        if kind in (SECTION_PAGE, SECTION_INFO):
            raw = unpack(raw)
        out[kind] = raw
    return out


def page_xml(path):
    """The <File> element of the page (Header, Template, SL symbols, CN
    connections, free graphics)."""
    s = sections(path)
    if SECTION_PAGE not in s:
        raise FormatError(f"{os.path.basename(path)} has no page section")
    return ET.fromstring(s[SECTION_PAGE][4:]).find(".//File")


def info_xml(path):
    s = sections(path)
    return ET.fromstring(s[SECTION_INFO][4:]).find(".//File") if SECTION_INFO in s else None


def text_of(p, language="DE"):
    """The text of a multi-language property <P><T id="DE">...</T></P>: the
    language asked for, else German (the language WSCAD projects are most
    often made in), else the first one; a plain property gives its val."""
    if p is None:
        return ""
    ts = {t.get("id"): (t.text or "") for t in p.findall("T")}
    if not ts:
        return p.get("val", "") or ""
    return ts.get(language) or ts.get("DE") or next(iter(ts.values()))


class JetDatabase:
    """The database of a WSCAD project in the older Access (Jet) format
    (Database/WSCAD6.MDB of SUITE; ELECTRIX keeps the same database in
    SQLite, WSCAD6.db): the same tables and columns, read with the package
    "access_parser".

    An Access table can have deleted columns: its definition counts the
    kept columns (column_count) and all column slots (next_column_id) apart,
    and the null bitmap of a record has a bit for every slot. access_parser
    sizes the bitmap with the kept count, so in a table with deleted columns
    (Symbol) the first columns and the texts after the fixed ones come out
    as null; the count set to the slots first makes the reading right."""

    def __init__(self, path):
        try:
            from access_parser import AccessParser
        except ImportError:
            raise RuntimeError("reading a WSCAD project with an Access database "
                               "(WSCAD6.MDB) needs the Python package \"access_parser\": "
                               "python -m pip install access-parser") from None
        self._tables = {}
        parser = AccessParser(path)
        for name in parser.catalog:
            if name.startswith("MSys"):
                continue
            try:
                table = parser.get_table(name)
                table.table_header.column_count = table.table_header.next_column_id
                self._tables[name] = table.parse()
            except Exception:
                self._tables[name] = {}

    def rows(self, table, columns):
        """The rows of a table, the named columns as keys; a column the
        table does not have gives None."""
        cols = self._tables.get(table) or {}
        n = max((len(v) for v in cols.values()), default=0)
        return [{c: (cols[c][i] if i < len(cols[c]) else None) for c in columns}
                for i in range(n)]


def _jet_database(folder):
    """The Access database of the project (WSCAD6.MDB, whatever the case of
    the letters), or None."""
    database = os.path.join(folder, "Database")
    upper = {n.upper(): n for n in os.listdir(database)} if os.path.isdir(database) else {}
    return os.path.join(database, upper["WSCAD6.MDB"]) if "WSCAD6.MDB" in upper else None


class Project:
    """A project folder: the database and the page files."""

    def __init__(self, folder):
        self.folder = folder
        self._jet = None
        self.db = None
        db = os.path.join(folder, "Database", "WSCAD6.db")
        if os.path.exists(db):
            # as_uri() encodes the path: a #, ? or % in a folder name stays part of the path
            self.db = sqlite3.connect(pathlib.Path(os.path.abspath(db)).as_uri() + "?mode=ro", uri=True)
        else:
            mdb = _jet_database(folder)
            if not mdb:
                raise FileNotFoundError(f"no WSCAD project (Database/WSCAD6.db "
                                        f"or Database/WSCAD6.MDB is missing): {folder}")
            self._jet = JetDatabase(mdb)
        files = {n.upper(): n for n in os.listdir(folder)}
        self.pages = []
        for r in self._rows("Page", ("PageID", "FileName", "FileType", "Ref",
                                     "Width", "Height", "AspF", "AspL")):
            pid, name, kind, ref, w, h, asp_f, asp_l = (r[c] for c in (
                "PageID", "FileName", "FileType", "Ref", "Width", "Height", "AspF", "AspL"))
            found = files.get((name or "").upper())
            self.pages.append({"id": pid, "file": os.path.join(folder, found) if found else None,
                               "name": name, "kind": kind, "ref": ref, "width": w, "height": h,
                               "plant": asp_f or "", "location": asp_l or ""})
        # order: page groups (structure + page kind) in the order of their
        # first PageID (as WSCAD made them, the order of its PDF export),
        # within a group by page number
        first = {}
        for s in sorted(self.pages, key=lambda s: s["id"]):
            first.setdefault(_page_order(s["name"])[0], s["id"])
        self.pages.sort(key=lambda s: (first[_page_order(s["name"])[0]], _page_order(s["name"])[1]))

    def close(self):
        if self.db is not None:
            self.db.close()

    def _rows(self, table, columns):
        """The rows of a table, the named columns as keys: from SQLite as a
        query, from the Access database from the parsed table."""
        if self._jet is not None:
            return self._jet.rows(table, columns)
        return [dict(zip(columns, r)) for r in self.db.execute(
            f"SELECT {', '.join(columns)} FROM {table}")]

    def schematic_pages(self):
        return [s for s in self.pages if (s["kind"] or "").lower() == "wseld" and s["file"]]

    def symbols(self):
        """SymbolID -> row (designator, PageID, x, y, ItemType)."""
        return {r["SymbolID"]: {"id": r["SymbolID"], "parent": r["ParentID"],
                                "type": r["ItemType"], "tag": r["BMK"] or "",
                                "page": r["PageID"], "x": r["x"], "y": r["y"]}
                for r in self._rows("Symbol", ("SymbolID", "ParentID", "ItemType", "BMK",
                                               "PageID", "x", "y"))}

    def terminals(self):
        """(SymbolID, PinID) -> (name, number, x, y) relative to the symbol."""
        return {(r["SymbolID"], r["PinID"]): (r["Name"] or "", r["Number"] or "", r["x"], r["y"])
                for r in self._rows("Pin", ("SymbolID", "PinID", "Name", "Number", "x", "y"))}

    def connections(self):
        columns = ("SymbolID1", "Pin1", "SymbolID2", "Pin2", "PageID", "Colorcode", "Dimension",
                   "Potential", "WireName", "WireType", "CableID")
        text = {"Colorcode", "Dimension", "Potential", "WireName", "WireType"}
        return [{c: ((r[c] or "") if c in text else r[c]) for c in columns}
                for r in self._rows("Connection", columns)]

    def articles(self):
        """SymbolID -> article number and manufacturer from the data table
        (type 57 = article, 63 = manufacturer)."""
        out = {}
        if self._jet is not None:
            rows = [(r["ID"], r["Type"], r["Data"])
                    for r in self._jet.rows("Data", ("ID", "Type", "Data"))
                    if r["Type"] in (57, 63)]
        else:
            rows = self.db.execute("SELECT ID, Type, Data FROM Data WHERE Type IN (57, 63)")
        for sid, kind, value in rows:
            out.setdefault(sid, {})[{57: "article", 63: "manufacturer"}[kind]] = value
        return out


def _page_order(name):
    """=A1+ST_PLAN.0003.WSELD -> (=A1+ST_PLAN, 3): groups as in the file
    name, by number within them."""
    stem, _, rest = (name or "").rpartition(".")
    base, _, nr = stem.rpartition(".")
    return (base.upper(), int(nr) if nr.isdigit() else 0)
