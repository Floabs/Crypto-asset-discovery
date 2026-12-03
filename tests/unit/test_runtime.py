from pqcinv.scanners.runtime import proc_net_listen


def test_proc_net_listen_parses_ipv4_and_ipv6(tmp_path):
    (tmp_path / "net").mkdir()
    (tmp_path / "net" / "tcp").write_text(
        "  sl  local_address rem_address   st\n"
        "   0: 00000000:0016 00000000:0000 0A 0\n"          # 0.0.0.0:22 LISTEN
        "   1: 0100007F:1F90 00000000:0000 0A 0\n"          # 127.0.0.1:8080 LISTEN
        "   2: 0100007F:A000 0100007F:0016 01 0\n")         # ESTABLISHED -> ignored
    (tmp_path / "net" / "tcp6").write_text(
        "  sl  local_address rem_address st\n"
        "   0: 00000000000000000000000000000000:01BB 00000000000000000000000000000000:0000 0A 0\n")
    out = proc_net_listen(str(tmp_path))
    assert "0.0.0.0:22 " in out and "127.0.0.1:8080 " in out and "[::]:443 " in out
    assert out.count("\n") == 2
