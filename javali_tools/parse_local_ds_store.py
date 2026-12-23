import argparse
import os
import re
import struct

from rich.text import Text

try:
    from .presentation import print_panel, safe, table
except ImportError:  # pragma: no cover - supports direct script execution
    from presentation import print_panel, safe, table


class ParsingError(Exception):
    pass


class DataBlock:

    def __init__(self, data, debug=False):
        self.data = data
        self.pos = 0
        self.debug = debug

    def offset_read(self, length, offset=None):
        offset_pos = self.pos if offset is None else offset

        if len(self.data) < offset_pos + length:
            raise ParsingError(
                f'Buffer overflow: requested {length} bytes at offset {offset_pos}, total length {len(self.data)}'
            )

        if offset is None:
            self.pos += length

        return self.data[offset_pos:offset_pos + length]

    def skip(self, length):
        if self.pos + length > len(self.data):
            raise ParsingError('Attempted to skip past end of data buffer')
        self.pos += length

    def read_filename(self):
        length, = struct.unpack('>I', self.offset_read(4))
        filename_bytes = self.offset_read(2 * length)
        return filename_bytes.decode('utf-16be', errors='ignore')

    def skip_record_value(self):
        struct_id, = struct.unpack('>I', self.offset_read(4))
        struct_type_bytes = self.offset_read(4)
        struct_type = struct_type_bytes.decode('utf-8', errors='ignore')

        if struct_type in ('bool', 'ICVO', 'LSVO', 'dscl'):
            self.skip(1)
        elif struct_type in ('type', 'long', 'shor', 'fwsw', 'fwvh', 'icvt', 'lsvt', 'vSrn', 'vstl'):
            self.skip(4)
        elif struct_type in ('comp', 'dutc', 'icgo', 'icsp', 'logS', 'lg1S', 'lssp', 'modD', 'moDD', 'phyS', 'ph1S'):
            self.skip(8)
        elif struct_type == 'blob':
            blen, = struct.unpack('>I', self.offset_read(4))
            self.skip(blen)
        elif struct_type in ('ustr', 'cmmt', 'extn', 'GRP0'):
            blen, = struct.unpack('>I', self.offset_read(4))
            self.skip(2 * blen)
        elif struct_type == 'BKGD':
            self.skip(12)
        elif struct_type in ('Iloc', 'fwi0'):
            self.skip(16)
        elif struct_type == 'dilc':
            self.skip(32)
        elif struct_type == 'lsvo':
            self.skip(76)
        elif struct_type in ('icvo', 'info'):
            pass


class DS_Store(DataBlock):

    def __init__(self, data, debug=False):
        super().__init__(data, debug)
        self.root = self.__read_header()
        self.offsets = self.__read_offsets()
        self.toc = self.__read_TOC()

    def __read_header(self):
        if len(self.data) < 36:
            raise ParsingError('Header too short')

        magic1, magic2 = struct.unpack('>II', self.offset_read(8))
        if magic1 != 0x1 or magic2 != 0x42756431:
            raise ParsingError('Invalid .DS_Store header magic bytes')

        offset, size, offset2 = struct.unpack('>III', self.offset_read(12))
        if offset != offset2:
            raise ParsingError('Header offset validation failed')

        self.skip(16)
        return DataBlock(self.offset_read(size, offset + 4), debug=self.debug)

    def __read_offsets(self):
        count, = struct.unpack('>I', self.root.offset_read(4))
        self.root.skip(4)

        offsets = []
        for _ in range(count):
            address, = struct.unpack('>I', self.root.offset_read(4))
            if address != 0:
                offsets.append(address)

        section_end = (count // 256 + 1) * 256 * 4 - count * 4
        if self.root.pos + section_end <= len(self.root.data):
            self.root.skip(section_end)

        return offsets

    def __read_TOC(self):
        count, = struct.unpack('>I', self.root.offset_read(4))
        toc = {}
        for _ in range(count):
            toc_len, = struct.unpack('>b', self.root.offset_read(1))
            toc_name = self.root.offset_read(toc_len).decode('utf-8', errors='ignore')
            block_id, = struct.unpack('>I', self.root.offset_read(4))
            toc[toc_name] = block_id
        return toc

    def __get_block(self, block_id):
        if block_id >= len(self.offsets):
            raise ParsingError(f'Block ID {block_id} out of bounds')

        addr = self.offsets[block_id]
        offset = (int(addr) >> 5) << 5
        size = 1 << (int(addr) & 0x1F)
        return DataBlock(self.offset_read(size, offset + 4), debug=self.debug)

    def traverse_root(self):
        filenames = []

        # Find DSDB key case-insensitively
        dsdb_id = None
        for key, block_id in self.toc.items():
            if key.upper() == 'DSDB':
                dsdb_id = block_id
                break

        if dsdb_id is not None:
            try:
                root = self.__get_block(dsdb_id)
                root_id, = struct.unpack('>I', root.offset_read(4))
                filenames.extend(self.traverse(root_id, set()))
            except Exception:
                pass

        # Fallback 1: Try all TOC blocks if DSDB didn't yield files
        if not filenames:
            for block_id in self.toc.values():
                try:
                    filenames.extend(self.traverse(block_id, set()))
                except Exception:
                    continue

        # Fallback 2: Raw UTF-16 Regex Scan if tree parsing returned no entries
        if not filenames:
            filenames = self.raw_utf16_scan()

        return filenames

    def traverse(self, block_id, visited=None):
        if visited is None:
            visited = set()
        if block_id in visited:
            return []
        visited.add(block_id)
        filenames = []
        node = self.__get_block(block_id)

        next_pointer, = struct.unpack('>I', node.offset_read(4))
        count, = struct.unpack('>I', node.offset_read(4))

        if next_pointer > 0:
            for _ in range(count):
                child_id, = struct.unpack('>I', node.offset_read(4))
                filenames.extend(self.traverse(child_id, visited))
                filename = node.read_filename()
                if filename:
                    filenames.append(filename)

            filenames.extend(self.traverse(next_pointer, visited))
        else:
            for _ in range(count):
                filename = node.read_filename()
                node.skip_record_value()
                if filename:
                    filenames.append(filename)

        return filenames

    def raw_utf16_scan(self):
        """Scans raw binary for valid UTF-16BE filename strings as a ultimate fallback."""
        matches = []
        # Pattern matches sequences of UTF-16BE characters (printable ASCII range)
        pattern = re.compile(b'(?:\x00[\x20-\x7e]){3,}')
        for match in pattern.findall(self.data):
            try:
                decoded = match.decode('utf-16be').strip()
                if decoded and not decoded.startswith('.'):
                    matches.append(decoded)
            except Exception:
                continue
        return matches


def parse_local_file(file_path):
    if not os.path.isfile(file_path):
        print_panel(
            "DS_Store Parser",
            Text(f"File not found: {file_path}", style="bold red"),
        )
        return

    try:
        with open(file_path, 'rb') as f:
            content = f.read()

        ds = DS_Store(content)
        extracted = ds.traverse_root()

        # Deduplicate results
        unique_files = list(dict.fromkeys(extracted))

        if unique_files:
            report = table("Extracted Finder Items", "Name", expand=False)
            for name in unique_files:
                report.add_row(safe(name))
            print_panel(
                "DS_Store Parser",
                report,
                subtitle=f"{len(unique_files)} item(s) extracted from {file_path}",
            )
        else:
            print_panel(
                "DS_Store Parser",
                Text("No file or folder records were found.", style="yellow"),
                subtitle=f"Parsed successfully: {file_path}",
            )

    except Exception as e:
        print_panel(
            "DS_Store Parser",
            Text(f"Parsing failed: {e}", style="bold red"),
            subtitle=str(file_path),
        )


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description="Parse local .DS_Store file")
    parser.add_argument('-f', '--file', required=True, help='Path to local .DS_Store file')
    args = parser.parse_args()

    parse_local_file(args.file)
