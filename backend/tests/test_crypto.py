import itertools

import pytest

from ghostpaper.crypto import merkle
from ghostpaper.crypto.primitives import CryptoError, DHKey, SigningKey, b64e, open_sealed, random_bytes, seal, sha256
from ghostpaper.crypto.protocol import (
    TOKEN_LEN,
    TOKEN_MAX,
    Package,
    ReleaseToken,
    UnlockError,
    build_package,
    issue_token,
    release_key_for,
    unlock_package,
)
from ghostpaper.crypto.shamir import combine_shares, split_secret


def test_sealed_box_roundtrip_and_label_binding():
    k = DHKey.generate()
    blob = seal(k.public, b"secret share", b"label-a")
    assert open_sealed(k.sk, blob, b"label-a") == b"secret share"
    with pytest.raises(CryptoError):
        open_sealed(k.sk, blob, b"label-b")  # context binding
    with pytest.raises(CryptoError):
        open_sealed(DHKey.generate().sk, blob, b"label-a")


def test_shamir_any_three_of_five_reconstruct_and_two_do_not():
    secret = random_bytes(32)
    shares = split_secret(secret)
    assert len(shares) == 5
    for combo in itertools.combinations(shares, 3):
        assert combine_shares(list(combo)) == secret
    for combo in itertools.combinations(shares, 2):
        with pytest.raises(CryptoError):
            combine_shares(list(combo))
    # duplicates of the same share must not count twice
    with pytest.raises(CryptoError):
        combine_shares([shares[0], shares[0], shares[1]])


@pytest.mark.parametrize("n", list(range(1, 34)) + [500])
def test_merkle_paths_verify_and_detect_tamper(n):
    leaves = [merkle.leaf_hash(f"leaf-{i}".encode()) for i in range(n)]
    root = merkle.merkle_root(leaves)
    for i in range(n):
        p = merkle.audit_path(leaves, i)
        assert merkle.verify_path(leaves[i], i, n, p, root)
        bad = merkle.leaf_hash(b"tampered")
        assert not merkle.verify_path(bad, i, n, p, root)


def _setup():
    centre = DHKey.generate()
    tsk = DHKey.generate()
    rs_ed, rs_x = SigningKey.generate(), DHKey.generate()
    master = random_bytes(32)
    rk = release_key_for(master, 7, 42)
    pkg = build_package(exam_id=7, centre_id=42, paper_id="P-42", epoch=1_800_000_000, not_after=1_800_014_400, plaintext=b'{"paper":"x"}',
                        centre_x_pk=centre.public, time_pk=tsk.public, release_key=rk, rs_ed_pk=rs_ed.public, rs_x_pk=rs_x.public, beacon_pk=b"\x00" * 32)
    tok = issue_token(exam_id=7, centre_id=42, epoch=1_800_000_000, not_after=1_800_014_400, bitmap=0b10101, time_sk=tsk.sk, release_key=rk,
                      centre_x_pk=centre.public, rs_x_sk=rs_x.sk, rs_sign=rs_ed.sign)
    return centre, tsk, rs_ed, rs_x, master, pkg, tok


def test_token_is_at_most_200_bytes_binary_and_text():
    *_, tok = _setup()
    raw = tok.encode()
    assert len(raw) == TOKEN_LEN == 148
    assert len(raw) <= TOKEN_MAX == 200
    assert len(tok.encode_text()) <= 200  # base64url for SMS: 198 chars
    assert ReleaseToken.decode_text(tok.encode_text()).encode() == raw


def test_unlock_success_and_failures():
    centre, tsk, rs_ed, rs_x, master, pkg, tok = _setup()
    now = 1_800_000_100
    assert unlock_package(tok, pkg, centre.sk, 42, now) == b'{"paper":"x"}'
    # expired
    with pytest.raises(UnlockError) as e:
        unlock_package(tok, pkg, centre.sk, 42, 1_800_014_401)
    assert e.value.code == "EXPIRED"
    # tampered token byte -> signature fails
    raw = bytearray(tok.encode())
    raw[60] ^= 1
    with pytest.raises(UnlockError) as e:
        unlock_package(ReleaseToken.decode(bytes(raw)), pkg, centre.sk, 42, now)
    assert e.value.code == "BAD_SIGNATURE"
    # wrong centre
    with pytest.raises(UnlockError) as e:
        unlock_package(tok, pkg, centre.sk, 43, now)
    assert e.value.code == "WRONG_CENTRE"
    # wrong device key (stolen package, no credential)
    with pytest.raises(UnlockError) as e:
        unlock_package(tok, pkg, DHKey.generate().sk, 42, now)
    assert e.value.code in ("BAD_RELEASE_KEY", "DECRYPT_FAILED")
    # tampered ciphertext
    bad = Package(pkg.header, pkg.nonce, pkg.ciphertext[:-1] + bytes([pkg.ciphertext[-1] ^ 1]))
    with pytest.raises(UnlockError) as e:
        unlock_package(tok, bad, centre.sk, 42, now)
    assert e.value.code == "DECRYPT_FAILED"


def test_fewer_than_three_trustees_in_bitmap_rejected():
    centre, tsk, rs_ed, rs_x, master, pkg, _ = _setup()
    tok = issue_token(exam_id=7, centre_id=42, epoch=1_800_000_000, not_after=1_800_014_400, bitmap=0b00011, time_sk=tsk.sk,
                      release_key=release_key_for(master, 7, 42), centre_x_pk=centre.public, rs_x_sk=rs_x.sk, rs_sign=rs_ed.sign)
    with pytest.raises(UnlockError) as e:
        unlock_package(tok, pkg, centre.sk, 42, 1_800_000_100)
    assert e.value.code == "THRESHOLD"


def test_full_collusion_before_T_cannot_decrypt():
    """All 5 trustees + the centre + the release service key cooperate, but the
    beacon has not released time_sk: any substitute time key is rejected and
    the AEAD key cannot be derived."""
    centre, tsk, rs_ed, rs_x, master, pkg, _ = _setup()
    guess = DHKey.generate()
    forged = issue_token(exam_id=7, centre_id=42, epoch=1_800_000_000, not_after=1_800_014_400, bitmap=0b11111, time_sk=guess.sk,
                         release_key=release_key_for(master, 7, 42), centre_x_pk=centre.public, rs_x_sk=rs_x.sk, rs_sign=rs_ed.sign)
    with pytest.raises(UnlockError) as e:
        unlock_package(forged, pkg, centre.sk, 42, 1_799_999_000)
    assert e.value.code == "BAD_TIME_KEY"


def test_release_key_of_one_centre_is_useless_for_another():
    m = random_bytes(32)
    assert release_key_for(m, 1, 1) != release_key_for(m, 1, 2)
    assert release_key_for(m, 1, 1) != release_key_for(m, 2, 1)
