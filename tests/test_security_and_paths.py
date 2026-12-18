"""PRD C13–C26. All payloads and all scanner invocations are synthetic."""

import base64
import hashlib
from pathlib import Path
from zipfile import ZipFile

import pytest
from fixtures import TEST_SECRET, docx, pdf

from team_git.files.extract import extract_file
from team_git.models import EventRecord, ProjectBinding, RawAttachmentRef, ResolvedFile, TeamRegistry
from team_git.security import gate, paths, redact

MIB = 1024**2


@pytest.mark.parametrize(
    "name",
    [
        ".ENV.local",
        "a.pem",
        "B.key",
        "id_test",
        ".ssh/config",
        ".aws/a",
        "secrets/note",
        "credentials.json",
        "cache.sqlite-wal",
        "notes.db",
    ],
)
def test_C13_blacklist(name):
    assert paths.is_blacklisted_path("nested/" + name)[0]
    assert not paths.is_blacklisted_path("notes/plan.txt")[0]


def test_C14_tighten(workspace):
    (workspace / ".teamshareignore").write_text("# temporary\n*.draft\n", encoding="utf8")
    patterns = paths.load_teamshareignore(workspace)
    for name in ("a/plan.draft", ".env"):
        assert paths.is_blacklisted_path(name, patterns)[0]
    assert not paths.is_blacklisted_path("plan.md", patterns)[0]


@pytest.mark.parametrize("invalid", [b"!.env", b"../bad", b"a\x00b", b"\xff"])
def test_C14_invalid(workspace, invalid):
    (workspace / ".teamshareignore").write_bytes(invalid)
    with pytest.raises(paths.IgnoreParseError):
        paths.load_teamshareignore(workspace)


def test_C15_normalization():
    assert paths.normalize_logical_path("folder\\cafe\u0301.txt") == "folder/café.txt"
    for pair in [("A", "a"), ("café", "cafe\u0301"), ("a", "A/b"), ("X/Y", "x/y")]:
        assert paths.check_case_collisions(pair)
    assert not paths.check_case_collisions(["a/b", "a/c"])


@pytest.mark.parametrize(
    "invalid",
    [
        "/abs",
        "C:note",
        r"\\host\share",
        "../a",
        "a/../b",
        "a.",
        "b ",
        "a\x00",
        "a\n",
        *("a" + c + "b" for c in '<>:"|?*'),
        *(
            f"dir/{n}.txt"
            for n in ["con", "prn", "AUX", "nul", *(f"{d}{i}" for d in ("COM", "lpt") for i in range(1, 10))]
        ),
    ],
)
def test_C15_reject(invalid):
    with pytest.raises(paths.PathPolicyError):
        paths.normalize_logical_path(invalid)


def test_C16_links_and_escape(workspace, tmp_path):
    real = workspace / "data"
    real.mkdir()
    file = real / "note"
    file.write_bytes(b"note")
    outside = tmp_path / "elsewhere"
    outside.write_bytes(b"other")
    (workspace / "leaf").symlink_to(file)
    (workspace / "dir").symlink_to(real, target_is_directory=True)
    assert paths.validate_local_file_safe(file, [workspace])[0]
    for p in (workspace / "leaf", workspace / "dir" / "note", outside):
        assert not paths.validate_local_file_safe(p, [workspace])[0]


def snapshot(path):
    data = path.read_bytes()
    return (
        ResolvedFile(
            RawAttachmentRef(path.stem, path.name, local_path=str(path)),
            True,
            path,
            len(data),
            hashlib.sha256(data).hexdigest(),
        ),
        path.name,
        1,
    )


def inspect_files(scanner, *files, confirmed=None, timeout=30, events=()):
    return gate.run_publish_gate(
        project=ProjectBinding("bid"),
        registry=TeamRegistry(),
        events=list(events),
        raw_events=[],
        files=[snapshot(p) if isinstance(p, Path) else p for p in files],
        privacy_blocked=False,
        unverified_origin=False,
        gitleaks_bin=str(scanner),
        gitleaks_timeout=timeout,
        env_secrets={"QA_API_TOKEN": TEST_SECRET},
        confirmed_binary_paths=confirmed,
    )


def assert_held(result):
    assert not result.allowed and result.status == "held", [i.code for i in result.issues]
    assert not result.resolved_files and not result.approved_file_bytes
    assert TEST_SECRET not in repr(result.issues)


@pytest.mark.parametrize("extra", [0, 1])
def test_C17_single_limit(workspace, fake_gitleaks, extra):
    p = workspace / "a.txt"
    p.write_bytes(b"qa.  " * MIB + b"x" * extra)
    r = inspect_files(fake_gitleaks, p)
    assert r.allowed, r.issues
    (f,) = r.resolved_files
    assert (f.bytes, f.sha256, f.file_version) == (5 * MIB + extra, hashlib.sha256(p.read_bytes()).hexdigest(), 1)
    if extra:
        assert f.mode == "reference" and f.omit_reason and not f.object_path and not r.approved_file_bytes
    else:
        assert f.mode == "original" and r.approved_file_bytes[f.object_path] == p.read_bytes()


def test_C18_lower_bound_and_dedup(workspace, fake_gitleaks):
    files = []
    for i in (1, 2, 3, 1, 4):
        p = workspace / f"file{len(files)}.txt"
        p.write_bytes(f"QA{i}. ".encode() * MIB if i != 4 else b"x")
        files.append(p)
    result = inspect_files(fake_gitleaks, *files)
    assert result.allowed, result.issues
    # Three distinct 5 MiB objects cannot fit once the signed manifest and handoff
    # are included. The one-byte file alone cannot close that gap.
    stored_size = sum(map(len, result.approved_file_bytes.values()))
    assert stored_size == 10 * MIB + 1
    assert [f.mode for f in result.resolved_files] == ["original", "original", "reference", "original", "original"]
    assert result.resolved_files[0].object_path == result.resolved_files[3].object_path
    assert result.resolved_files[2].object_path is None
    assert any(issue.code == "BUNDLE_LIMIT" for issue in result.issues)


def test_C19_never_reference_risk(workspace, fake_gitleaks):
    p = workspace / "unsafe.txt"
    p.write_bytes(TEST_SECRET.encode() + b"qa.  " * MIB)
    assert_held(inspect_files(fake_gitleaks, p))
    p.write_bytes(b"before")
    old = snapshot(p)
    p.write_bytes(b"change")
    result = inspect_files(fake_gitleaks, old)
    assert_held(result)
    assert "FILE_CHANGED" in {i.code for i in result.issues}


def test_C20_redaction():
    auth = base64.b64encode(b"qa:fixture-only").decode()
    values = [auth, TEST_SECRET, "13800138000", "11010519491231002X", "4111111111111111", "内部禁词", "/Users/fixture"]
    options = dict(
        env_secrets=redact.collect_sensitive_env_values({"QA_API_TOKEN": TEST_SECRET}), forbidden_terms=["内部禁词"]
    )
    raw = "Authorization: Basic " + "\n".join(values) + "\n保留文本"
    clean, report = redact.redact_text(raw, home_dir="/Users/fixture", **options)
    assert report and "保留文本" in clean
    for v in values:
        assert v not in clean and v not in repr(report)
    assert not redact.scan_residual_high_risk(clean, **options)
    assert redact.scan_residual_high_risk(TEST_SECRET, **options)


def test_C20_whole_tool_output(fake_gitleaks):
    assert redact.sanitize_tool_event("Read", ["ok.txt", ".env"], "before and after") == (
        "[WITHHELD: sensitive-file]",
        True,
    )
    result = inspect_files(fake_gitleaks, events=[EventRecord("e", "s", 1, "tool_summary", text="unknown origin")])
    assert not result.sanitized_events and result.withheld_count == 1


def word_hidden(path, part):
    # Repackage a real DOCX with a text box or comments part, invisible to paragraph-only extraction.
    docx(path)
    with ZipFile(path) as z:
        parts = {n: z.read(n) for n in z.namelist()}
    if part == "box":
        box = f"<w:p><w:r><w:pict><w:txbxContent><w:p><w:r><w:t>{TEST_SECRET}</w:t></w:r></w:p></w:txbxContent></w:pict></w:r></w:p>"
        parts["word/document.xml"] = parts["word/document.xml"].replace(b"<w:body>", b"<w:body>" + box.encode())
    else:
        parts["word/comments.xml"] = (
            f'<w:comments xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:comment w:id="0"><w:p><w:r><w:t>{TEST_SECRET}</w:t></w:r></w:p></w:comment></w:comments>'
        ).encode()
    with ZipFile(path, "w") as z:
        for n, data in parts.items():
            z.writestr(n, data)


@pytest.mark.parametrize("kind", ["md", "txt", "script", "data", "pdf", "paragraph", "table", "box", "comment"])
def test_C21_text_scan(workspace, fake_gitleaks, kind):
    if kind in ("md", "txt"):
        p = workspace / f"input.{kind}"
        p.write_text(TEST_SECRET, encoding="utf8")
    elif kind in ("script", "data"):
        p = workspace / "input.html"
        p.write_text(
            f"<p>visible</p><script>{TEST_SECRET}</script>"
            if kind == "script"
            else f'<p data-note="{TEST_SECRET}">visible</p>',
            encoding="utf8",
        )
    elif kind == "pdf":
        p = pdf(workspace / "input.pdf", TEST_SECRET)
    else:
        p = workspace / "input.docx"
        if kind in ("paragraph", "table"):
            docx(
                p, text=TEST_SECRET if kind == "paragraph" else "正文", cell=TEST_SECRET if kind == "table" else "表格"
            )
        else:
            word_hidden(p, kind)
    out = extract_file(p)
    assert out.ok and TEST_SECRET in (out.scan_text or out.text)
    if kind in ("script", "data"):
        assert "visible" in out.text and TEST_SECRET not in out.text
    assert_held(inspect_files(fake_gitleaks, p, confirmed={p.name}))


def test_C21_clean_and_pii(workspace, fake_gitleaks):
    p = docx(workspace / "draft.docx")
    r = inspect_files(fake_gitleaks, p, pdf(workspace / "clean.pdf", "An ordinary document for QA."))
    assert r.allowed and len(r.approved_file_bytes) == 2, r.issues
    assert (fake_gitleaks.parent / "calls").read_bytes()
    assert_held(inspect_files(fake_gitleaks, docx(p, cell="电话 13800138000")))


@pytest.mark.parametrize("kind", ["encrypted", "broken_pdf", "broken_docx", "ole_docx"])
def test_C22_broken_not_confirmable(attachments, kind, fake_gitleaks, workspace):
    if kind == "ole_docx":
        p = workspace / "encrypted.docx"
        p.write_bytes(bytes.fromhex("d0cf11e0a1b11ae1") + b"EncryptedPackage")
    else:
        p = attachments[kind]
    assert extract_file(p).must_hold
    assert_held(inspect_files(fake_gitleaks, p, confirmed={p.name}))


@pytest.mark.parametrize("kind", ["png", "scan"])
def test_C23_confirm_exact_bytes(attachments, kind, fake_gitleaks):
    p = attachments[kind]
    assert extract_file(p).requires_confirm
    r = inspect_files(fake_gitleaks, p)
    assert not r.allowed and r.status == "confirm_required" and r.pending_confirm_files == [p.name]
    assert not r.approved_file_bytes
    confirmed = {p.name + "@" + hashlib.sha256(p.read_bytes()).hexdigest()}
    r = inspect_files(fake_gitleaks, p, confirmed=confirmed)
    assert r.allowed and list(r.approved_file_bytes.values()) == [p.read_bytes()]
    p.write_bytes(p.read_bytes() + b"\n")
    assert not inspect_files(fake_gitleaks, p, confirmed=confirmed).allowed


@pytest.mark.parametrize(
    ("mode", "code"),
    [("pass", None), ("missing", "MISSING"), ("leak", "HIT"), ("crash", "ERROR"), ("timeout", "TIMEOUT")],
)
def test_C24_scanner_both_layers(mode, code, gitleaks_factory, workspace):
    p = workspace / "sample.txt"
    p.write_bytes(b"ordinary content")
    scanner = workspace / "absent" if mode == "missing" else gitleaks_factory(mode)
    timeout = 1 if mode == "timeout" else 15
    r = inspect_files(scanner, p, timeout=timeout)
    ok, issues = gate.run_pre_push_gitleaks(workspace, gitleaks_bin=str(scanner), timeout_seconds=timeout)
    if code is None:
        assert ok and r.allowed
    else:
        assert_held(r)
        assert not ok
        assert (r.issues[0].code, issues[0].code) == ("GITLEAKS_" + code,) * 2


def test_C25_C26_final_scan_and_snapshot(workspace, monkeypatch, fake_gitleaks):
    names = {
        "manifest.json",
        "HANDOFF.md",
        "messages.jsonl",
        "transcript.md",
        "subagents/a/messages.jsonl",
        "sidechat/b/messages.jsonl",
        "objects/sha256/ab/object.png",
        "index/2026-12/a/b.json",
    }
    for name in names:
        path = workspace / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"{}")
    run = gate.subprocess.run
    observed = set()

    def observe(argv, **kwargs):
        root = Path(argv[-1])
        observed.update(p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file())
        result = run(argv, **kwargs)
        (workspace / "HANDOFF.md").write_bytes(b"changed")
        return result

    monkeypatch.setattr(gate.subprocess, "run", observe)
    ok, issues = gate.run_pre_push_gitleaks(workspace, gitleaks_bin=str(fake_gitleaks))
    assert observed == names
    assert not ok and issues[0].code == "STAGING_CHANGED"
