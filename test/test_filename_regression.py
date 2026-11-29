# type: ignore

"""
Regression tests for Windows filename sanitization/validation corner cases.

Background
----------
A file gateway sanitizes uploaded names with ``pathvalidate`` before writing
them to a Windows share. Two classes of defects were found:

1. Device-name evasion: names that Windows resolves to a console device passed
   through untouched and were also reported as valid, so writing them hit the
   device instead of creating a file. Variants include trailing spaces before
   the extension (``"CON .txt"``), compound extensions (``"nul .tar.gz"``),
   the console pseudo-devices (``"CONIN$"``/``"CONOUT$"``) and dot/space
   prefixed forms (``".NUL"``).
2. Over-sanitization: over-long names were truncated on raw bytes, which could
   drop the extension and break downstream distribution.

The invariants enforced here are:

* on Windows/universal, a name that resolves to a reserved device is rejected
  by validation and neutralized by sanitization;
* the output of ``sanitize_filename`` is always accepted by
  ``validate_filename``/``is_valid_filename`` (consistent conclusions);
* an already valid name is returned byte-for-byte unchanged;
* truncation is byte-accurate for the configured file system encoding and
  keeps the extension whenever it fits.

Refer:
https://learn.microsoft.com/en-us/windows/win32/fileio/naming-a-file
"""

import pytest

from pathvalidate import (
    ErrorReason,
    Platform,
    ValidationError,
    is_valid_filename,
    sanitize_filename,
    validate_filename,
)
from pathvalidate._common import truncate_filename_str

WINDOWS_PLATFORMS = ["windows", "universal", Platform.WINDOWS, Platform.UNIVERSAL]
NON_WINDOWS_PLATFORMS = ["linux", "posix", "macos", Platform.LINUX, Platform.POSIX]


# ---------------------------------------------------------------------------
# Device-name evasion samples
#
# Each entry is a name that Windows resolves to a reserved device, including
# the space/dot/extension disguises that previously bypassed detection.
# ``device`` is the reserved stem the validator must report.
# ---------------------------------------------------------------------------
DEVICE_EVASION_SAMPLES = [
    # reported incidents
    ("CON .txt", "CON"),
    ("nul .tar.gz", "NUL"),
    ("CONIN$", "CONIN$"),
    # the matching output console pseudo-device
    ("CONOUT$", "CONOUT$"),
    # case insensitivity
    ("con .txt", "CON"),
    ("Nul .TAR.GZ", "NUL"),
    # trailing spaces / periods, with and without an extension
    ("NUL  ", "NUL"),
    ("CON.", "CON"),
    ("CON ", "CON"),
    ("CON .", "CON"),
    # leading dots/spaces are stripped by Windows before device resolution
    (".NUL", "NUL"),
    (" .NUL", "NUL"),
    (".NUL.txt", "NUL"),
    # spaces between the stem and the extension
    ("COM1 .log", "COM1"),
    ("lpt9.txt", "LPT9"),
    # the full basic reserved set with an extension
    ("PRN.txt", "PRN"),
    ("AUX .dat", "AUX"),
    ("CLOCK$", "CLOCK$"),
    ("com0.dat", "COM0"),
    ("LPT¹", "LPT¹"),
    # multiple dots: only the part before the first dot matters on Windows
    ("CON ..txt", "CON"),
    ("CON.txt.bak", "CON"),
]


# Names that look similar to reserved devices but are ordinary files.
# They must validate as legal and be returned completely untouched.
DEVICE_NEAR_MISS_SAMPLES = [
    "CONIN",
    "CONOUT",
    "CONSOLE",
    "CONSOLE.TXT",
    "NULL.txt",
    "nulity.doc",
    "CON1.txt",  # CON followed by a digit is not reserved; COM/LPT are
    "acorn.txt",
    "printer.pdf",
    "auxiliary.log",
    "CON .txt.bak".replace("CON", "CXN"),  # different stem, space still legal
    "file .txt",
    "a .txt",
]


@pytest.mark.parametrize(["value", "device"], DEVICE_EVASION_SAMPLES)
class TestDeviceNameEvasion:
    @pytest.mark.parametrize("platform", WINDOWS_PLATFORMS)
    def test_validator_rejects(self, value, device, platform):
        assert not is_valid_filename(value, platform=platform)

        with pytest.raises(ValidationError) as e:
            validate_filename(value, platform=platform)
        assert e.value.reason == ErrorReason.RESERVED_NAME
        assert e.value.reserved_name.upper() == device

    @pytest.mark.parametrize("platform", WINDOWS_PLATFORMS)
    def test_sanitizer_neutralizes_and_stays_valid(self, value, device, platform):
        sanitized = sanitize_filename(value, platform=platform)

        # the reserved stem must no longer be resolvable as a device
        assert not sanitized or is_valid_filename(sanitized, platform=platform)
        if sanitized:
            stem = sanitized.lstrip(" .").split(".", 1)[0].rstrip(" .").upper()
            assert stem != device

    @pytest.mark.parametrize("platform", NON_WINDOWS_PLATFORMS)
    def test_non_windows_platforms_unaffected(self, value, device, platform):
        # POSIX/macOS have no DOS device namespace
        assert is_valid_filename(value, platform=platform)


@pytest.mark.parametrize("value", DEVICE_NEAR_MISS_SAMPLES)
@pytest.mark.parametrize("platform", WINDOWS_PLATFORMS)
class TestDeviceNameNearMisses:
    def test_valid(self, value, platform):
        validate_filename(value, platform=platform)
        assert is_valid_filename(value, platform=platform)

    def test_untouched(self, value, platform):
        assert sanitize_filename(value, platform=platform) == value


# ---------------------------------------------------------------------------
# Valid names that must be returned byte-for-byte unchanged
# ---------------------------------------------------------------------------
UNTOUCHED_SAMPLES = [
    "report 2026 (final).txt",
    "normal name.dat",
    "新規ファイル.xlsx",
    ".gitignore",
    ".bashrc",
    "a.b.c.tar.gz",
    "trailing-dash-",
    "under_score_",
    "1234567890",
]


@pytest.mark.parametrize("value", UNTOUCHED_SAMPLES)
@pytest.mark.parametrize("platform", WINDOWS_PLATFORMS)
def test_valid_names_untouched(value, platform):
    assert is_valid_filename(value, platform=platform)
    assert sanitize_filename(value, platform=platform) == value


# ---------------------------------------------------------------------------
# Truncation: byte-accurate per encoding, extension preserved
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    ["encoding", "char", "char_bytes"],
    [
        ("utf-8", "あ", 3),
        ("utf-16", "あ", 2),
        ("utf-16-le", "あ", 2),
        ("utf-32", "あ", 4),
    ],
)
def test_truncation_byte_accurate_and_extension_kept(encoding, char, char_bytes):
    max_len = 255
    value = char * 200 + ".txt"

    result = truncate_filename_str(value, encoding, max_len)

    assert len(result.encode(encoding)) <= max_len
    assert result.endswith(".txt")
    # the extension is intact, only the stem was shortened
    assert result.startswith(char)


def test_truncation_keeps_compound_extension():
    value = "a" * 260 + ".tar.gz"

    result = truncate_filename_str(value, "utf-8", 255)

    assert len(result.encode("utf-8")) <= 255
    assert result.endswith(".tar.gz")
    assert result == "a" * (255 - len(".tar.gz")) + ".tar.gz"


def test_truncation_no_extension_plain_cut():
    value = "a" * 300
    assert truncate_filename_str(value, "utf-8", 255) == "a" * 255


def test_truncation_dotfile_plain_cut():
    value = "." + "x" * 300
    result = truncate_filename_str(value, "utf-8", 255)
    assert len(result.encode("utf-8")) == 255
    assert result.startswith(".")


def test_truncation_extension_too_large_falls_back():
    # the extension alone exceeds the limit: the name is cut as a plain
    # string instead of producing an empty stem
    value = "ab." + "x" * 260
    result = truncate_filename_str(value, "utf-8", 255)
    assert len(result.encode("utf-8")) == 255


def test_truncation_within_limit_is_identity():
    value = "a" * 250 + ".txt"  # 254 bytes
    assert truncate_filename_str(value, "utf-8", 255) == value


@pytest.mark.parametrize(
    ["platform", "fs_encoding", "value", "max_len"],
    [
        ["universal", "utf-8", "あ" * 200 + ".txt", 255],
        ["universal", "utf-16", "あ" * 200 + ".txt", 255],
        ["windows", "utf-8", "a" * 260 + ".tar.gz", 255],
        ["linux", "utf-8", "a" * 300, 255],
    ],
)
def test_sanitize_truncation_roundtrip(platform, fs_encoding, value, max_len):
    sanitized = sanitize_filename(
        value,
        platform=platform,
        fs_encoding=fs_encoding,
        max_len=max_len,
    )

    assert len(sanitized.encode(fs_encoding)) <= max_len
    # the sanitized output must pass validation with the same parameters
    assert is_valid_filename(
        sanitized,
        platform=platform,
        fs_encoding=fs_encoding,
        max_len=max_len,
    )


# ---------------------------------------------------------------------------
# Consistency: validate and sanitize must reach the same conclusion
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "value",
    [sample[0] for sample in DEVICE_EVASION_SAMPLES] + DEVICE_NEAR_MISS_SAMPLES + UNTOUCHED_SAMPLES,
)
@pytest.mark.parametrize("platform", WINDOWS_PLATFORMS)
def test_sanitize_output_always_validates(value, platform):
    sanitized = sanitize_filename(value, platform=platform)
    if not sanitized:
        return

    # the sanitizer's own conclusion and the validator's must agree
    assert is_valid_filename(sanitized, platform=platform)
    validate_filename(sanitized, platform=platform)
