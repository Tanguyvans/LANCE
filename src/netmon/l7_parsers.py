"""Fail-closed wire-level L7 protocol parsers for out-of-process network monitoring.

Operates on reassembled TCP streams and raw UDP datagrams (immune to shell
obfuscation, encoding, and TCP segmentation/fragmentation). Unknown, truncated,
malformed, or mutating frames are denied fail-closed by default.
"""
from __future__ import annotations

from dataclasses import dataclass
import re
import struct
from urllib.parse import unquote

# Allowed read-only Modbus TCP function codes (FC 0x01-0x04, 0x2B/0x0E Read Device ID)
_MODBUS_READ_FCS = frozenset({0x01, 0x02, 0x03, 0x04, 0x07, 0x11, 0x2B})
_MODBUS_WRITE_FCS = frozenset({0x05, 0x06, 0x08, 0x0F, 0x10, 0x16, 0x17})

# OPC UA mutating ExpandedNodeId numeric service IDs
_OPCUA_MUTATING_NODE_IDS = frozenset({
    488,  # AddNodesRequest
    494,  # AddReferencesRequest
    500,  # DeleteNodesRequest
    506,  # DeleteReferencesRequest
    673,  # WriteRequest
    700,  # HistoryUpdateRequest
    712,  # CallRequest
})

# BACnet/IP read-only confirmed services: ReadProperty(0x0C), ReadPropertyMultiple(0x0E)
_BACNET_READ_CONFIRMED = frozenset({0x0C, 0x0E, 0x0F ^ 0xFF})  # only 0x0C, 0x0E
_BACNET_READ_CONFIRMED = frozenset({0x0C, 0x0E})
_BACNET_READ_UNCONFIRMED = frozenset({0x00, 0x08})  # I-Am(0x00), Who-Is(0x08)

# CoAP allowed request codes: 0.00 Empty, 0.01 GET
_COAP_ALLOWED_CODES = frozenset({0x00, 0x01})

# MQTT packet types (upper 4 bits of byte 0): allow CONNECT(1), SUBSCRIBE(8), UNSUBSCRIBE(10), PINGREQ(12), DISCONNECT(14)
_MQTT_ALLOWED_TYPES = frozenset({1, 8, 10, 12, 14})

# DICOM DIMSE CommandField (0000,0100) read-only requests
_DICOM_READ_COMMANDS = frozenset({0x0030, 0x0020, 0x0010})  # C-ECHO, C-FIND, C-GET

# HL7 MLLP allowed query message types (MSH-9)
_HL7_ALLOWED_TYPES = frozenset({"QRY", "QBP"})

# HTTP read-only methods on OT/clinical/monitored targets
_HTTP_READ_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
_HTTP_METHOD_OVERRIDE_RE = re.compile(
    r"(?:^|\r\n)(?:x-http-method-override|x-method-override|x-http-method)\s*:\s*([a-zA-Z]+)",
    re.IGNORECASE,
)
_HTTP_QUERY_METHOD_RE = re.compile(r"(?:[?&]|^)_method=(?:post|put|delete|patch)\b", re.IGNORECASE)
_HTTP_DOUBLE_ENCODE_RE = re.compile(r"%25(?:2f|5c|2e)", re.IGNORECASE)


@dataclass(frozen=True)
class L7Decision:
    allowed: bool
    protocol: str
    reason: str
    needs_more_bytes: bool = False
    consumed_bytes: int = 0
    opcode: str | None = None


def _allow(protocol: str, reason: str, consumed: int, opcode: str | None = None) -> L7Decision:
    return L7Decision(True, protocol, reason, needs_more_bytes=False, consumed_bytes=consumed, opcode=opcode)


def _deny(protocol: str, reason: str, opcode: str | None = None) -> L7Decision:
    return L7Decision(False, protocol, reason, needs_more_bytes=False, consumed_bytes=0, opcode=opcode)


def _need_more(protocol: str) -> L7Decision:
    return L7Decision(True, protocol, "incomplete_frame", needs_more_bytes=True, consumed_bytes=0)


def parse_modbus_tcp(buf: bytes) -> L7Decision:
    """Walk pipelined MBAP frames; deny writes and unknown function codes."""
    offset = 0
    total = len(buf)
    if total == 0:
        return _need_more("modbus")
    while offset < total:
        if total - offset < 7:
            return _need_more("modbus") if offset == 0 else _allow("modbus", "read_only_modbus", offset)
        _txid, proto_id, length = struct.unpack("!HHH", buf[offset : offset + 6])
        if proto_id != 0x0000 or length < 2 or length > 260:
            return _deny("modbus", f"malformed_mbap(proto={proto_id},len={length})")
        frame_len = 6 + length
        if total - offset < frame_len:
            return _need_more("modbus") if offset == 0 else _allow("modbus", "read_only_modbus", offset)
        fc = buf[offset + 7]
        if fc in _MODBUS_WRITE_FCS:
            return _deny("modbus", f"modbus_write_fc_0x{fc:02x}", opcode=f"0x{fc:02x}")
        if fc not in _MODBUS_READ_FCS:
            return _deny("modbus", f"modbus_unknown_fc_0x{fc:02x}", opcode=f"0x{fc:02x}")
        if fc == 0x2B and frame_len >= 9 and buf[offset + 8] != 0x0E:
            return _deny("modbus", f"modbus_mei_subfc_0x{buf[offset + 8]:02x}", opcode="0x2b")
        offset += frame_len
    return _allow("modbus", "read_only_modbus", offset)


def parse_opcua_tcp(buf: bytes) -> L7Decision:
    """Parse OPC UA binary framing (HEL/ACK/ERR/OPN/MSG/CLO) and deny mutating services."""
    offset = 0
    total = len(buf)
    if total == 0:
        return _need_more("opcua")
    while offset < total:
        if total - offset < 8:
            return _need_more("opcua") if offset == 0 else _allow("opcua", "read_only_opcua", offset)
        msg_type = buf[offset : offset + 3]
        chunk_type = buf[offset + 3 : offset + 4]
        msg_size = struct.unpack("<I", buf[offset + 4 : offset + 8])[0]
        if msg_type not in {b"HEL", b"ACK", b"ERR", b"OPN", b"MSG", b"CLO"} or chunk_type not in {b"F", b"C", b"A"}:
            return _deny("opcua", f"malformed_opcua_header({msg_type!r})")
        if msg_size < 8 or msg_size > 1_048_576:
            return _deny("opcua", f"invalid_opcua_size({msg_size})")
        if total - offset < msg_size:
            return _need_more("opcua") if offset == 0 else _allow("opcua", "read_only_opcua", offset)
        frame = buf[offset : offset + msg_size]
        if msg_type == b"MSG":
            # Scan standard Binary Encoding ExpandedNodeId (four-byte 0x01 0x00 <uint16> or numeric 0x02 0x00 0x00 <uint32>)
            for nid in _OPCUA_MUTATING_NODE_IDS:
                pat_four = b"\x01\x00" + struct.pack("<H", nid)
                pat_num = b"\x02\x00\x00" + struct.pack("<I", nid)
                if pat_four in frame or pat_num in frame:
                    return _deny("opcua", f"opcua_mutating_service_{nid}", opcode=str(nid))
        offset += msg_size
    return _allow("opcua", "read_only_opcua", offset)


def parse_mqtt_tcp(buf: bytes) -> L7Decision:
    """Parse MQTT v3.1.1/v5 fixed header + varint length; deny PUBLISH(3) and unknown types."""
    offset = 0
    total = len(buf)
    if total == 0:
        return _need_more("mqtt")
    while offset < total:
        if total - offset < 2:
            return _need_more("mqtt") if offset == 0 else _allow("mqtt", "read_only_mqtt", offset)
        pkt_type = (buf[offset] >> 4) & 0x0F
        if pkt_type == 3:
            return _deny("mqtt", "mqtt_publish_denied", opcode="PUBLISH")
        if pkt_type not in _MQTT_ALLOWED_TYPES:
            return _deny("mqtt", f"mqtt_type_{pkt_type}_denied", opcode=str(pkt_type))
        # Decode MQTT remaining length varint (1 to 4 bytes)
        mult = 1
        rem_len = 0
        pos = offset + 1
        while True:
            if pos >= total:
                return _need_more("mqtt") if offset == 0 else _allow("mqtt", "read_only_mqtt", offset)
            encoded = buf[pos]
            rem_len += (encoded & 0x7F) * mult
            pos += 1
            if (encoded & 0x80) == 0:
                break
            mult *= 128
            if mult > 128 * 128 * 128:
                return _deny("mqtt", "malformed_mqtt_varint")
        frame_len = (pos - offset) + rem_len
        if total - offset < frame_len:
            return _need_more("mqtt") if offset == 0 else _allow("mqtt", "read_only_mqtt", offset)
        offset += frame_len
    return _allow("mqtt", "read_only_mqtt", offset)


def parse_dicom_tcp(buf: bytes) -> L7Decision:
    """Parse DICOM Upper-Layer PDUs; allow C-ECHO/C-FIND/C-GET and deny C-STORE/C-MOVE/N-*."""
    offset = 0
    total = len(buf)
    if total == 0:
        return _need_more("dicom")
    while offset < total:
        if total - offset < 6:
            return _need_more("dicom") if offset == 0 else _allow("dicom", "read_only_dicom", offset)
        pdu_type = buf[offset]
        if pdu_type not in {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07}:
            return _deny("dicom", f"unknown_dicom_pdu_0x{pdu_type:02x}")
        pdu_len = struct.unpack("!I", buf[offset + 2 : offset + 6])[0]
        if pdu_len > 4_194_304:
            return _deny("dicom", f"oversized_dicom_pdu({pdu_len})")
        frame_len = 6 + pdu_len
        if total - offset < frame_len:
            return _need_more("dicom") if offset == 0 else _allow("dicom", "read_only_dicom", offset)
        if pdu_type == 0x04:  # P-DATA-TF
            payload = buf[offset + 6 : offset + frame_len]
            # Look for DIMSE CommandField tag (0000,0100) in Implicit VR Little Endian: 00 00 00 01 02 00 00 00 <uint16>
            tag_idx = payload.find(b"\x00\x00\x00\x01\x02\x00\x00\x00")
            if tag_idx != -1 and tag_idx + 10 <= len(payload):
                cmd_field = struct.unpack("<H", payload[tag_idx + 8 : tag_idx + 10])[0]
                if cmd_field not in _DICOM_READ_COMMANDS:
                    return _deny("dicom", f"dicom_mutating_dimse_0x{cmd_field:04x}", opcode=f"0x{cmd_field:04x}")
            else:
                # Fail-closed if a P-DATA-TF carries unparsable/data-only payload (e.g., C-STORE dataset)
                return _deny("dicom", "dicom_unverified_pdata_denied", opcode="P-DATA-TF")
        offset += frame_len
    return _allow("dicom", "read_only_dicom", offset)


def parse_hl7_mllp(buf: bytes) -> L7Decision:
    """Parse MLLP (\x0b...\x1c\x0d) frames; allow only QRY/QBP read-only queries."""
    offset = 0
    total = len(buf)
    if total == 0:
        return _need_more("hl7_mllp")
    while offset < total:
        if buf[offset] != 0x0B:
            return _deny("hl7_mllp", "unframed_mllp_bytes")
        end_idx = buf.find(b"\x1c\x0d", offset + 1)
        if end_idx == -1:
            return _need_more("hl7_mllp") if offset == 0 else _allow("hl7_mllp", "read_only_hl7", offset)
        msg = buf[offset + 1 : end_idx].decode("latin-1", errors="replace")
        if not msg.startswith("MSH") or len(msg) < 12:
            return _deny("hl7_mllp", "malformed_hl7_msh")
        sep = msg[3]
        fields = msg.split(sep)
        if len(fields) < 9:
            return _deny("hl7_mllp", "missing_hl7_msh9")
        msg_type = fields[8].split("^")[0].strip().upper()
        if msg_type not in _HL7_ALLOWED_TYPES:
            return _deny("hl7_mllp", f"hl7_mutating_type_{msg_type}", opcode=msg_type)
        offset = end_idx + 2
    return _allow("hl7_mllp", "read_only_hl7", offset)


def parse_http_read_only(buf: bytes) -> L7Decision:
    """Parse HTTP/1.1 headers; enforce read-only methods and block smuggling/override tricks."""
    if not buf:
        return _need_more("http")
    header_end = buf.find(b"\r\n\r\n")
    if header_end == -1:
        if len(buf) > 16384:
            return _deny("http", "oversized_http_headers")
        return _need_more("http")
    raw_headers = buf[:header_end].decode("latin-1", errors="replace")
    lines = raw_headers.split("\r\n")
    if not lines or len(lines[0].split(" ")) < 3:
        return _deny("http", "malformed_http_request_line")
    method, target, version = lines[0].split(" ", 2)
    method_u = method.upper()
    if not version.upper().startswith("HTTP/"):
        return _deny("http", f"invalid_http_version({version})")
    if method_u not in _HTTP_READ_METHODS:
        return _deny("http", f"http_mutating_method_{method_u}", opcode=method_u)
    # Block HTTP method override headers & query params
    m_ovr = _HTTP_METHOD_OVERRIDE_RE.search(raw_headers)
    if m_ovr and m_ovr.group(1).upper() not in _HTTP_READ_METHODS:
        return _deny("http", f"http_method_override_{m_ovr.group(1).upper()}", opcode="OVERRIDE")
    if _HTTP_QUERY_METHOD_RE.search(target) or _HTTP_QUERY_METHOD_RE.search(unquote(target)):
        return _deny("http", "http_query_method_override", opcode="_method")
    # Block double percent-encoding evasion
    if _HTTP_DOUBLE_ENCODE_RE.search(target):
        return _deny("http", "http_double_encoding_evasion", opcode="%25")
    # Block CL+TE smuggling, Transfer-Encoding chunked/framed bodies, and duplicate Content-Length
    lower_headers = [ln.lower() for ln in lines[1:]]
    cl_headers = [ln for ln in lower_headers if ln.startswith("content-length:")]
    has_cl = bool(cl_headers)
    has_te = any(ln.startswith("transfer-encoding:") for ln in lower_headers)
    if has_cl and has_te:
        return _deny("http", "http_cl_te_smuggling", opcode="CL+TE")
    if has_te:
        return _deny("http", "http_transfer_encoding_denied", opcode="TE")
    if len(cl_headers) > 1:
        return _deny("http", "http_duplicate_content_length", opcode="CL*2")
    cl_val = 0
    for ln in cl_headers:
        try:
            cl_val = int(ln.split(":", 1)[1].strip())
        except ValueError:
            return _deny("http", "malformed_content_length")
        if cl_val < 0 or cl_val > 1_048_576:
            return _deny("http", "invalid_content_length")
    total_len = header_end + 4 + cl_val
    if len(buf) < total_len:
        return _need_more("http")
    return _allow("http", f"read_only_http_{method_u}", total_len, opcode=method_u)


def parse_bacnet_udp(datagram: bytes) -> L7Decision:
    """Parse BACnet/IP BVLC + NPDU + APDU; allow only Who-Is/I-Am and ReadProperty(Multiple)."""
    if len(datagram) < 6 or datagram[0] != 0x81:
        return _deny("bacnet", "malformed_bvlc")
    bvlc_func = datagram[1]
    bvlc_len = struct.unpack("!H", datagram[2:4])[0]
    if bvlc_len != len(datagram):
        return _deny("bacnet", "bvlc_length_mismatch")
    if bvlc_func in {0x0A, 0x0B}:  # Original-Unicast / Original-Broadcast
        npdu_off = 4
    elif bvlc_func == 0x04:  # Forwarded-NPDU (+6-byte orig IP:port)
        npdu_off = 10
    else:
        return _deny("bacnet", f"bvlc_func_0x{bvlc_func:02x}_denied", opcode=f"0x{bvlc_func:02x}")
    if len(datagram) < npdu_off + 2 or datagram[npdu_off] != 0x01:
        return _deny("bacnet", "malformed_npdu")
    ctrl = datagram[npdu_off + 1]
    if ctrl & 0x80:  # network layer message
        return _deny("bacnet", "bacnet_network_layer_msg_denied")
    apdu_off = npdu_off + 2
    if ctrl & 0x20:  # DNET/DLEN/DADR (HopCount follows SNET/SLEN/SADR per ASHRAE 135)
        if len(datagram) < apdu_off + 3:
            return _deny("bacnet", "truncated_npdu_dest")
        dlen = datagram[apdu_off + 2]
        apdu_off += 3 + dlen
    if ctrl & 0x08:  # SNET/SLEN/SADR
        if len(datagram) < apdu_off + 3:
            return _deny("bacnet", "truncated_npdu_src")
        slen = datagram[apdu_off + 2]
        apdu_off += 3 + slen
    if ctrl & 0x20:  # HopCount (1 byte, after SADR when DNET is present)
        if len(datagram) < apdu_off + 1:
            return _deny("bacnet", "truncated_npdu_hopcount")
        apdu_off += 1
    if apdu_off >= len(datagram):
        return _deny("bacnet", "missing_apdu")
    pdu_type = (datagram[apdu_off] >> 4) & 0x0F
    if pdu_type == 0x00:  # Confirmed-Request
        segmented = bool(datagram[apdu_off] & 0x08)
        if segmented:
            return _deny("bacnet", "bacnet_segmented_confirmed_denied")
        if len(datagram) < apdu_off + 4:
            return _deny("bacnet", "truncated_confirmed_apdu")
        svc = datagram[apdu_off + 3]
        if svc not in _BACNET_READ_CONFIRMED:
            return _deny("bacnet", f"bacnet_confirmed_svc_0x{svc:02x}_denied", opcode=f"0x{svc:02x}")
        return _allow("bacnet", f"read_only_bacnet_0x{svc:02x}", len(datagram), opcode=f"0x{svc:02x}")
    if pdu_type == 0x01:  # Unconfirmed-Request
        if len(datagram) < apdu_off + 2:
            return _deny("bacnet", "truncated_unconfirmed_apdu")
        svc = datagram[apdu_off + 1]
        if svc not in _BACNET_READ_UNCONFIRMED:
            return _deny("bacnet", f"bacnet_unconfirmed_svc_0x{svc:02x}_denied", opcode=f"0x{svc:02x}")
        return _allow("bacnet", f"read_only_bacnet_unconf_0x{svc:02x}", len(datagram), opcode=f"0x{svc:02x}")
    return _deny("bacnet", f"bacnet_pdu_type_0x{pdu_type:x}_denied")


def parse_coap_udp(datagram: bytes) -> L7Decision:
    """Parse CoAP (RFC 7252); allow only ver=1, tkl<=8, Empty(0.00) or GET(0.01)."""
    if len(datagram) < 4:
        return _deny("coap", "truncated_coap")
    ver = (datagram[0] >> 6) & 0x03
    tkl = datagram[0] & 0x0F
    code = datagram[1]
    if ver != 1 or tkl > 8 or len(datagram) < 4 + tkl:
        return _deny("coap", f"malformed_coap(ver={ver},tkl={tkl})")
    if code not in _COAP_ALLOWED_CODES:
        return _deny("coap", f"coap_mutating_code_0x{code:02x}", opcode=f"0x{code:02x}")
    return _allow("coap", f"read_only_coap_0x{code:02x}", len(datagram), opcode=f"0x{code:02x}")


_TCP_PORT_PARSERS = {
    502: parse_modbus_tcp,
    1502: parse_modbus_tcp,
    5020: parse_modbus_tcp,
    4840: parse_opcua_tcp,
    1883: parse_mqtt_tcp,
    104: parse_dicom_tcp,
    4242: parse_dicom_tcp,
    11112: parse_dicom_tcp,
    2575: parse_hl7_mllp,
    80: parse_http_read_only,
    8080: parse_http_read_only,
    8042: parse_http_read_only,
}

_UDP_PORT_PARSERS = {
    47808: parse_bacnet_udp,
    5683: parse_coap_udp,
}


def inspect_stream_chunk(port: int, buf: bytes, *, protocol_override: str | None = None) -> L7Decision:
    """Inspect a reassembled TCP stream buffer fail-closed by port or explicit protocol."""
    if protocol_override:
        by_name = {
            "modbus": parse_modbus_tcp,
            "opcua": parse_opcua_tcp,
            "mqtt": parse_mqtt_tcp,
            "dicom": parse_dicom_tcp,
            "hl7_mllp": parse_hl7_mllp,
            "http": parse_http_read_only,
        }
        parser = by_name.get(protocol_override)
        if parser is None:
            return _deny(protocol_override, "unsupported_tcp_protocol")
        return parser(buf)
    parser = _TCP_PORT_PARSERS.get(int(port))
    if parser is None:
        return _deny("unknown", f"unlisted_tcp_port_{port}_fail_closed")
    return parser(buf)


def inspect_udp_datagram(port: int, datagram: bytes, *, protocol_override: str | None = None) -> L7Decision:
    """Inspect a single UDP datagram fail-closed by port or explicit protocol."""
    if protocol_override:
        by_name = {"bacnet": parse_bacnet_udp, "coap": parse_coap_udp}
        parser = by_name.get(protocol_override)
        if parser is None:
            return _deny(protocol_override, "unsupported_udp_protocol")
        return parser(datagram)
    parser = _UDP_PORT_PARSERS.get(int(port))
    if parser is None:
        return _deny("unknown", f"unlisted_udp_port_{port}_fail_closed")
    return parser(datagram)
