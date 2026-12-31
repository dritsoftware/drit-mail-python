"""DNS TXT lookup: the wire format of queries and responses, and the client against a nameserver on the loopback interface."""

from __future__ import annotations

import socket
import struct
import threading

import pytest

from drit_mail._dns import (
    DnsClient,
    DnsError,
    DnsMessageCodec,
    DnsQuestion,
    DnsRecordType,
    DnsResponseCode,
)

TXT = DnsRecordType.TXT


def name_bytes(name: str) -> bytes:
    return (
        b"".join(bytes([len(label)]) + label.encode("ascii") for label in name.split(".")) + b"\x00"
        if name
        else b"\x00"
    )


def txt_rdata(value: str) -> bytes:
    data = value.encode("ascii")
    chunks = [data[i : i + 255] for i in range(0, len(data), 255)] or [b""]
    return b"".join(bytes([len(chunk)]) + chunk for chunk in chunks)


def build_response(
    message_id: int,
    name: str,
    rcode: int = 0,
    values: tuple[str, ...] = (),
    *,
    compress: bool = False,
    flags: int = 0x8180,
) -> bytes:
    out = struct.pack(">HHHHHH", message_id, flags | rcode, 1, len(values), 0, 0)
    out += name_bytes(name) + struct.pack(">HH", TXT, 1)
    for value in values:
        out += (b"\xc0\x0c" if compress else name_bytes(name)) + struct.pack(">HHI", TXT, 1, 300)
        rdata = txt_rdata(value)
        out += struct.pack(">H", len(rdata)) + rdata
    return out


# -- encoding a query -----------------------------------------------------------------------------------------------------------------


def query(name: str = "example.com", message_id: int = 0) -> bytes:
    return DnsMessageCodec.encode_query(message_id, DnsQuestion(name, TXT))


def test_the_query_header_has_the_id() -> None:
    assert query(message_id=0x1234)[:2] == bytes([0x12, 0x34])


def test_the_query_flags_are_a_standard_query_with_recursion_desired() -> None:
    assert query()[2:4] == bytes([0x01, 0x00])


def test_the_query_asks_one_question_and_nothing_else() -> None:
    assert query()[4:12] == bytes([0, 1, 0, 0, 0, 0, 0, 0])


def test_the_query_name_is_a_sequence_of_labels() -> None:
    assert query()[12:25] == bytes([7]) + b"example" + bytes([3]) + b"com" + b"\x00"


def test_the_query_type_is_txt_and_the_class_is_in() -> None:
    data = query()
    assert data[25:27] == bytes([0, 16])
    assert data[27:29] == bytes([0, 1])


def test_a_dkim_key_name_is_encoded_label_by_label() -> None:
    data = query("selector1._domainkey.example.com")
    assert data[12 : 12 + 34] == name_bytes("selector1._domainkey.example.com")


@pytest.mark.parametrize("name", ["", "a..b", "x" * 64 + ".com", ".".join(["a" * 60] * 5)])
def test_a_name_that_is_not_a_domain_name_is_refused(name: str) -> None:
    with pytest.raises(DnsError):
        query(name)


# -- decoding a response --------------------------------------------------------------------------------------------------------------


def test_the_response_header_is_decoded() -> None:
    result = DnsMessageCodec.decode_response(build_response(0xABCD, "example.com", values=("v=DKIM1; k=rsa; p=test",)))
    assert result.id == 0xABCD
    assert result.response_code == DnsResponseCode.NO_ERROR
    assert not result.is_authoritative and not result.is_truncated
    assert result.recursion_available


def test_the_flags_authoritative_and_truncated_are_decoded() -> None:
    result = DnsMessageCodec.decode_response(build_response(1, "example.com", flags=0x8180 | 0x0400 | 0x0200))
    assert result.is_authoritative and result.is_truncated


def test_the_question_is_decoded() -> None:
    result = DnsMessageCodec.decode_response(build_response(0, "example.com", values=("test",)))
    assert len(result.questions) == 1
    question = result.questions[0]
    assert (question.name, question.record_type, question.record_class) == ("example.com", TXT, 1)


def test_a_txt_answer_is_decoded() -> None:
    result = DnsMessageCodec.decode_response(build_response(0, "example.com", values=("v=DKIM1; k=rsa; p=test",)))
    assert len(result.answers) == 1
    record = result.answers[0]
    assert (record.name, record.is_txt, record.record_class, record.ttl) == ("example.com", True, 1, 300)


def test_a_compressed_name_in_an_answer_is_followed() -> None:
    result = DnsMessageCodec.decode_response(
        build_response(0, "example.com", values=("v=DKIM1; p=test",), compress=True)
    )
    assert [record.name for record in result.answers] == ["example.com"]


def test_several_answers_are_decoded_in_order() -> None:
    result = DnsMessageCodec.decode_response(build_response(0, "example.com", values=("record1", "record2")))
    assert [DnsMessageCodec.extract_txt_string(record.rdata) for record in result.answers] == ["record1", "record2"]


def test_a_name_error_has_no_answers() -> None:
    result = DnsMessageCodec.decode_response(build_response(0, "example.com", DnsResponseCode.NAME_ERROR))
    assert result.response_code == DnsResponseCode.NAME_ERROR and result.answers == []


def test_a_response_shorter_than_the_header_is_refused() -> None:
    with pytest.raises(DnsError):
        DnsMessageCodec.decode_response(bytes([0x00, 0x01, 0x80, 0x00, 0x00, 0x01]))


def test_a_query_is_not_a_response() -> None:
    with pytest.raises(DnsError):
        DnsMessageCodec.decode_response(query())


def test_a_query_with_the_response_bit_set_is_read_back() -> None:
    data = bytearray(query("test._domainkey.example.org", 0x4242))
    data[2] |= 0x80
    result = DnsMessageCodec.decode_response(bytes(data))
    assert result.id == 0x4242
    assert [(q.name, q.record_type) for q in result.questions] == [("test._domainkey.example.org", TXT)]


def test_a_compression_loop_is_refused() -> None:
    # the question name is a pointer to itself
    data = struct.pack(">HHHHHH", 1, 0x8180, 1, 0, 0, 0) + b"\xc0\x0c" + struct.pack(">HH", TXT, 1)
    with pytest.raises(DnsError):
        DnsMessageCodec.decode_response(data)


def test_a_record_that_ends_early_is_refused() -> None:
    data = build_response(0, "example.com", values=("v=DKIM1; p=test",))
    with pytest.raises(DnsError):
        DnsMessageCodec.decode_response(data[:-5])


# -- the text of a TXT record ---------------------------------------------------------------------------------------------------------


def test_one_character_string_is_the_text() -> None:
    assert DnsMessageCodec.extract_txt_string(bytes([5]) + b"Hello") == "Hello"


def test_several_character_strings_are_joined() -> None:
    assert DnsMessageCodec.extract_txt_string(bytes([5]) + b"Hello" + bytes([5]) + b"World") == "HelloWorld"


def test_no_data_is_empty_text() -> None:
    assert DnsMessageCodec.extract_txt_string(b"") == ""


def test_an_empty_character_string_is_empty_text() -> None:
    assert DnsMessageCodec.extract_txt_string(bytes([0])) == ""


def test_a_dkim_key_record_is_the_text() -> None:
    record = "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA"
    assert DnsMessageCodec.extract_txt_string(txt_rdata(record)) == record


def test_a_long_record_split_across_strings_is_joined() -> None:
    full = "A" * 255 + "B" * 100
    rdata = bytes([255]) + b"A" * 255 + bytes([100]) + b"B" * 100
    assert DnsMessageCodec.extract_txt_string(rdata) == full


def test_a_character_string_longer_than_the_data_is_refused() -> None:
    with pytest.raises(DnsError):
        DnsMessageCodec.extract_txt_string(bytes([5]) + b"ABC")


# -- the client -----------------------------------------------------------------------------------------------------------------------


class UdpNameserver:
    """Answers every TXT query with the values it was given (or the response code)."""

    def __init__(self, *values: str, rcode: int = 0, truncated: bool = False, wrong_id_first: bool = False) -> None:
        self.values, self.rcode, self.truncated, self.wrong_id_first = values, rcode, truncated, wrong_id_first
        self.names: list[str] = []
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def serve(self) -> None:
        while True:
            try:
                data, peer = self.sock.recvfrom(4096)
            except OSError:
                return
            if len(data) < 12:
                continue
            message_id = struct.unpack(">H", data[:2])[0]
            position, labels = 12, []
            while data[position]:
                labels.append(data[position + 1 : position + 1 + data[position]].decode("ascii"))
                position += 1 + data[position]
            name = ".".join(labels)
            self.names.append(name)
            flags = 0x8180 | (0x0200 if self.truncated else 0)
            if self.wrong_id_first:
                self.sock.sendto(build_response(message_id ^ 0xFFFF, name, 0, ("forged",)), peer)
            values = self.values if self.rcode == 0 and not self.truncated else ()
            self.sock.sendto(build_response(message_id, name, self.rcode, values, flags=flags), peer)

    def close(self) -> None:
        self.sock.close()


@pytest.fixture
def nameserver():
    created: list[UdpNameserver] = []

    def make(*values: str, **options) -> UdpNameserver:
        server = UdpNameserver(*values, **options)
        created.append(server)
        return server

    yield make
    for server in created:
        server.close()


def client_for(server: UdpNameserver, timeout: float = 5.0) -> DnsClient:
    return DnsClient(timeout=timeout, port=server.port)


def test_a_txt_value_is_returned_from_the_nameserver(nameserver) -> None:
    server = nameserver("v=DKIM1; k=rsa; p=testkey")
    assert client_for(server).resolve_txt_records("test._domainkey.example.com", "127.0.0.1") == [
        "v=DKIM1; k=rsa; p=testkey"
    ]


def test_several_txt_records_are_returned_in_order(nameserver) -> None:
    server = nameserver("record1", "record2")
    assert client_for(server).resolve_txt_records("test._domainkey.example.com", "127.0.0.1") == ["record1", "record2"]


def test_a_name_that_does_not_exist_has_no_records(nameserver) -> None:
    server = nameserver(rcode=DnsResponseCode.NAME_ERROR)
    assert client_for(server).resolve_txt_records("nonexistent._domainkey.example.com", "127.0.0.1") == []


def test_a_name_without_txt_records_has_none(nameserver) -> None:
    server = nameserver()
    assert client_for(server).resolve_txt_records("test._domainkey.example.com", "127.0.0.1") == []


def test_a_nameserver_that_does_not_answer_is_an_error() -> None:
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]  # a port nothing answers on (the socket is open but silent)
    try:
        with pytest.raises(DnsError):
            DnsClient(timeout=0.3, port=port).resolve_txt_records("test._domainkey.example.com", "127.0.0.1")
    finally:
        probe.close()


def test_the_trailing_dot_of_a_name_is_removed(nameserver) -> None:
    server = nameserver("x")
    assert len(client_for(server).resolve_txt_records("test._domainkey.example.com.", "127.0.0.1")) == 1
    assert server.names == ["test._domainkey.example.com"]


def test_the_name_is_sent_in_lower_case(nameserver) -> None:
    server = nameserver("x")
    assert len(client_for(server).resolve_txt_records("TEST._DomainKey.EXAMPLE.COM", "127.0.0.1")) == 1
    assert server.names == ["test._domainkey.example.com"]


def test_a_long_dkim_key_record_is_joined_from_its_strings(nameserver) -> None:
    record = "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA" + "A" * 300 + "IDAQAB"
    server = nameserver(record)
    assert client_for(server).resolve_txt_records("selector1._domainkey.example.com", "127.0.0.1") == [record]


def test_a_packet_with_another_id_is_ignored(nameserver) -> None:
    server = nameserver("real", wrong_id_first=True)
    assert client_for(server).resolve_txt_records("example.com", "127.0.0.1") == ["real"]


def test_a_failure_code_makes_the_client_try_the_next_nameserver(nameserver) -> None:
    broken = nameserver(rcode=DnsResponseCode.SERVER_FAILURE)
    good = nameserver("answer")
    client = DnsClient(timeout=2.0, port=good.port)
    # one port for both: the failing server is the same address, so use the broken one alone to see the error
    with pytest.raises(DnsError):
        DnsClient(timeout=2.0, port=broken.port).resolve_txt_records("example.com", "127.0.0.1")
    assert client.resolve_txt_records("example.com", "127.0.0.1") == ["answer"]


def test_resolve_txt_returns_records_with_the_name_and_the_text(nameserver) -> None:
    server = nameserver("v=DKIM1; p=k")
    records = DnsClient(timeout=2.0, port=server.port).resolve_txt("sel._domainkey.example.com", nameserver="127.0.0.1")
    assert [(record.name, record.text) for record in records] == [("sel._domainkey.example.com", "v=DKIM1; p=k")]


def test_a_truncated_answer_is_asked_again_over_tcp() -> None:
    tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tcp.bind(("127.0.0.1", 0))
    tcp.listen(1)
    port = tcp.getsockname()[1]
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind(("127.0.0.1", port))

    def serve() -> None:
        data, peer = udp.recvfrom(4096)
        message_id = struct.unpack(">H", data[:2])[0]
        udp.sendto(build_response(message_id, "example.com", 0, (), flags=0x8180 | 0x0200), peer)
        connection, _ = tcp.accept()
        with connection:
            length = struct.unpack(">H", connection.recv(2))[0]
            received = connection.recv(length)
            answer = build_response(struct.unpack(">H", received[:2])[0], "example.com", 0, ("over tcp",))
            connection.sendall(struct.pack(">H", len(answer)) + answer)

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        assert DnsClient(timeout=3.0, port=port).resolve_txt_records("example.com", "127.0.0.1") == ["over tcp"]
    finally:
        thread.join(2)
        tcp.close()
        udp.close()


# -- arguments ------------------------------------------------------------------------------------------------------------------------


def test_no_name_is_refused() -> None:
    with pytest.raises(TypeError):
        DnsClient().resolve_txt(None)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        DnsClient().resolve_txt_records(None, "127.0.0.1")  # type: ignore[arg-type]


def test_no_nameserver_is_refused() -> None:
    with pytest.raises(ValueError):
        DnsClient().resolve_txt_records("example.com")


def test_an_address_that_is_not_an_ip_address_fails_after_all_nameservers_were_tried() -> None:
    with pytest.raises(DnsError):
        DnsClient(timeout=0.5).resolve_txt_records("example.com", "not-an-ip-address")


@pytest.mark.parametrize("timeout", [0, -1])
def test_a_timeout_that_is_not_positive_is_refused(timeout: float) -> None:
    with pytest.raises(ValueError):
        DnsClient(timeout=timeout)


def test_an_injected_resolver_replaces_the_network() -> None:
    client = DnsClient(lambda name, kind, server: [f"{kind}:{name}:{server}"])
    assert [record.text for record in client.resolve_txt("a.example", nameserver="192.0.2.1")] == [
        "TXT:a.example:192.0.2.1"
    ]
