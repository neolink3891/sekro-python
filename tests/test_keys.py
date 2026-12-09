"""Messaging key files: layout, constructors, the 0600 / no-overwrite generation, the CLI."""

from __future__ import annotations

import json
import os
import pickle
import stat
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

from sekro import MessagingKey, errors, keys
from sekro.cli import main
from sekro.crypto._ec import b64decode, public_from_x963, verify_raw
from sekro.crypto.pairwise import registration_proof_message

from .conftest import BUSINESS_ID


def test_pem_layout(messaging_key: MessagingKey) -> None:
    pem = messaging_key.to_pem().decode()
    lines = pem.splitlines()
    assert lines[0] == "# sekro messaging key v1: key agreement"
    assert lines[1] == "-----BEGIN PRIVATE KEY-----"
    second = lines.index("# sekro messaging key v1: signing")
    assert lines[second + 1] == "-----BEGIN PRIVATE KEY-----"
    assert pem.count("-----BEGIN PRIVATE KEY-----") == 2
    # Each block is a standard PKCS#8 P-256 key that ordinary PEM readers load.
    first_block = pem.split("# sekro messaging key v1: signing")[0]
    loaded = serialization.load_pem_private_key(first_block.encode(), password=None)
    assert isinstance(loaded, ec.EllipticCurvePrivateKey)
    assert MessagingKey.from_pem(pem) == messaging_key
    assert MessagingKey.from_pem(pem.encode()) == messaging_key


def test_ka_first_then_sig(messaging_key: MessagingKey) -> None:
    pem = messaging_key.to_pem().decode()
    ka_part, sig_part = pem.split("# sekro messaging key v1: signing")
    swapped = MessagingKey.from_pem(sig_part + ka_part)
    assert swapped.ka_key_id == messaging_key.sig_key_id


def test_bad_pems(messaging_key: MessagingKey) -> None:
    pem = messaging_key.to_pem().decode()
    one = pem.split("# sekro messaging key v1: signing")[0]
    with pytest.raises(errors.MessagingKeyFileError):
        MessagingKey.from_pem(one)
    with pytest.raises(errors.MessagingKeyFileError):
        MessagingKey.from_pem(pem + one)
    with pytest.raises(errors.MessagingKeyFileError):
        MessagingKey.from_pem("nothing here")
    p384 = ec.generate_private_key(ec.SECP384R1()).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    with pytest.raises(errors.MessagingKeyFileError):
        MessagingKey.from_pem(p384 + p384)
    edkey = ed25519.Ed25519PrivateKey.generate().private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    with pytest.raises(errors.MessagingKeyFileError):
        MessagingKey.from_pem(edkey + edkey)
    encrypted = ec.generate_private_key(ec.SECP256R1()).private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(b"pw"),
    )
    with pytest.raises(errors.MessagingKeyFileError):
        MessagingKey.from_pem(encrypted + encrypted)
    same = one + one.replace("# sekro messaging key v1: key agreement", "# sekro messaging key v1: signing")
    with pytest.raises(errors.MessagingKeyFileError):
        MessagingKey.from_pem(same)
    corrupt = pem.replace(pem.splitlines()[2], "A" * 64, 1)
    with pytest.raises(errors.MessagingKeyFileError):
        MessagingKey.from_pem(corrupt)


def test_from_env(messaging_key: MessagingKey) -> None:
    pem = messaging_key.to_pem().decode()
    assert MessagingKey.from_env("K", environ={"K": pem}) == messaging_key
    assert MessagingKey.from_env("K", environ={"K": pem.replace("\n", "\\n")}) == messaging_key
    with pytest.raises(errors.ConfigurationError):
        MessagingKey.from_env("MISSING", environ={})


def test_generate_writes_0600_and_refuses_overwrite(tmp_path: Path) -> None:
    path = tmp_path / "key.pem"
    key = keys.generate(path)
    if os.name == "posix":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert MessagingKey.from_file(path) == key
    before = path.read_bytes()
    with pytest.raises(FileExistsError):
        keys.generate(path)
    assert path.read_bytes() == before


def test_generate_respects_restrictive_umask(tmp_path: Path) -> None:
    old = os.umask(0o000)  # even a permissive umask gives 0600
    try:
        path = tmp_path / "key.pem"
        keys.generate(path)
    finally:
        os.umask(old)
    if os.name == "posix":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_public_bundle(messaging_key: MessagingKey) -> None:
    bundle = messaging_key.public_bundle(BUSINESS_ID)
    assert set(bundle) == {"ka_public_key", "sig_public_key", "proof"}
    ka, sig = b64decode(bundle["ka_public_key"]), b64decode(bundle["sig_public_key"])
    assert len(ka) == len(sig) == 65 and ka[0] == sig[0] == 4
    assert verify_raw(
        public_from_x963(sig), b64decode(bundle["proof"]), registration_proof_message(BUSINESS_ID, ka, sig)
    )
    assert not verify_raw(
        public_from_x963(sig), b64decode(bundle["proof"]), registration_proof_message("biz_other", ka, sig)
    )
    assert len(messaging_key.ka_key_id) == 32


def test_repr_shows_only_key_ids(messaging_key: MessagingKey) -> None:
    text = repr(messaging_key)
    assert text == f"MessagingKey(ka_key_id={messaging_key.ka_key_id!r}, sig_key_id={messaging_key.sig_key_id!r})"
    assert str(messaging_key) == text
    with pytest.raises(TypeError):
        pickle.dumps(messaging_key)


def test_cli_generate_and_export(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = tmp_path / "key.pem"
    assert main(["keys", "generate", str(path)]) == 0
    out = capsys.readouterr()
    assert "BEGIN" not in out.out + out.err
    key = MessagingKey.from_file(path)
    assert key.ka_key_id in out.err
    assert main(["keys", "generate", str(path)]) == 1  # refuses to overwrite
    capsys.readouterr()
    assert main(["keys", "export-public", str(path), "--business-id", BUSINESS_ID]) == 0
    bundle = json.loads(capsys.readouterr().out)
    assert bundle["ka_public_key"] == key.ka_public_key and bundle["sig_public_key"] == key.sig_public_key
    sig = b64decode(bundle["sig_public_key"])
    assert verify_raw(
        public_from_x963(sig),
        b64decode(bundle["proof"]),
        registration_proof_message(BUSINESS_ID, b64decode(bundle["ka_public_key"]), sig),
    )
    assert main(["keys", "export-public", str(path)]) == 2  # the business id is required
    assert main(["keys", "export-public", str(tmp_path / "missing.pem"), "--business-id", BUSINESS_ID]) == 1


def test_cli_generate_with_business_id(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SEKRO_BUSINESS_ID", BUSINESS_ID)
    assert main(["keys", "generate", str(tmp_path / "k.pem")]) == 0
    assert set(json.loads(capsys.readouterr().out)) == {"ka_public_key", "sig_public_key", "proof"}


def test_cli_version(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit):
        main(["--version"])
    assert "0.1.1" in capsys.readouterr().out


def test_from_pem_accepts_literal_backslash_n(messaging_key: MessagingKey) -> None:
    pem = messaging_key.to_pem().decode()
    one_line = pem.replace("\n", "\\n")  # how some secrets managers and .env files keep it
    assert MessagingKey.from_pem(one_line) == messaging_key
    assert MessagingKey.from_pem(one_line.encode()) == messaging_key
    assert MessagingKey.from_pem(pem.replace("\n", "\\r\\n")) == messaging_key
    assert MessagingKey.from_pem(pem) == messaging_key  # real newlines: untouched
