from pqcinv.scanners.secrets import redact, scan_builtin


def test_redact_never_reveals_more_than_four_chars():
    s = "AKIAIOSFODNN7EXAMPL3"
    r = redact(s)
    assert s not in r and r.startswith("AKIA") and "20" in r
    assert redact("short") == "***"


def test_builtin_rules(ctx, tmp_path):
    root = tmp_path / "srv"
    (root / "app").mkdir(parents=True)
    (root / "app" / ".env").write_text("AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPL3\nDB_PASSWORD=Sup3rS3cretPw!\n"
                                       "OTHER_PASSWORD=changeme\n")
    (root / "app" / "tool.py").write_text('password = "hunter2hunter2"\n')
    (root / "app" / "tests").mkdir()
    (root / "app" / "tests" / "app.conf").write_text("password=realLookingButTest1\n")
    n = scan_builtin(ctx, [str(root)])
    found = {(a["rule"], a["path"].rsplit("/", 1)[-1]) for a in ctx.inv.assets if a["kind"] == "secret"}
    assert ("AWS Access Key", ".env") in found
    assert ("Passwort-Zuweisung", ".env") in found
    assert not any(p == "tool.py" for _, p in found), "generic rules must not fire in source files"
    assert not any(p == "app.conf" for _, p in found), "generic rules must not fire in test trees"
    assert n == 2   # placeholder 'changeme' ignored
    for a in ctx.inv.assets:
        assert "Sup3rS3cretPw" not in str(a) and "IOSFODNN7" not in str(a)
