"""Shared address policy, without URL normalization or runtime dependencies."""

import re
from collections.abc import Sequence
from itertools import pairwise

SECRET_WORDS = (
    "accept",
    "accept-invitation",
    "accept-invite",
    "account-recovery",
    "activate",
    "activation",
    "change-password",
    "claim",
    "confirm",
    "confirm-email",
    "confirmation",
    "create-password",
    "email-confirmation",
    "email-verification",
    "forgot-password",
    "invitation",
    "invitations",
    "invite",
    "invites",
    "join",
    "login-link",
    "magic",
    "magic-link",
    "new-password",
    "opt-out",
    "otp",
    "password",
    "password-reset",
    "password-reset-confirm",
    "passwordless",
    "recover",
    "recovery",
    "reset",
    "reset-password",
    "secret",
    "secrets",
    "set-password",
    "share",
    "shared",
    "sign-in-link",
    "signed",
    "token",
    "tokens",
    "unsubscribe",
    "verification",
    "verify",
    "verify-email",
)
_PLAIN = frozenset(("create", "done", "edit", "email", "expired", "new", "sent", "success"))
_LOWER = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")
_PLACEHOLDER = re.compile(
    r"(?::[A-Za-z_][A-Za-z0-9_]{0,31}|\{[A-Za-z_][A-Za-z0-9_:?]{0,31}\}|\[[.A-Za-z_][.A-Za-z0-9_]{0,31}\])"
)
_URL = re.compile(r"^((?:[a-z][a-z0-9+.-]*:)?//)(?:[^/]*@)?([^/]*)(.*)\Z", re.IGNORECASE | re.ASCII | re.DOTALL)
_UUID = re.compile(r"[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}")
_ASCII_BYTE = re.compile(r"%([0-7][0-9A-Fa-f])")
_HIGH_BYTE = re.compile(r"%[89A-Fa-f][0-9A-Fa-f]")


def _word(text: str) -> str:
    return re.sub(r"[.][a-z]{2,5}\Z", "", text.translate(_LOWER)).replace("-", "").replace("_", "")


def _decode(segment: str) -> str:
    for _ in range(3):
        decoded = _ASCII_BYTE.sub(lambda match: chr(int(match[1], 16)), segment)
        if decoded == segment:
            break
        segment = decoded
    return _HIGH_BYTE.sub("-", segment)


def _kind(char: str) -> int:
    return 0 if char <= "9" else 1 if char <= "Z" else 2


def _looks_secret(part: str) -> bool:
    if "@" in part or _UUID.search(part):
        return True
    length = pairs = changes = 0
    for run in re.findall(r"[A-Za-z0-9]+", part):
        size = len(run)
        if size >= 16 and re.search(r"[0-9]", run) and re.search(r"[A-Za-z]", run):
            return True
        length += size
        pairs += size - 1
        for before_char, char in pairwise(run):
            before, now = _kind(before_char), _kind(char)
            if now != before and not (before == 1 and now == 2):
                changes += 1
    return length >= 12 and changes * 4 >= pairs


class PathRedactor:
    """Mask secret-looking path segments; a custom word list replaces the default."""

    PLACEHOLDER = ":token"

    def __init__(self, secret_words: Sequence[str] | None = None, enabled: bool = True) -> None:
        if type(enabled) is not bool:
            raise TypeError("enabled must be a boolean")
        words = SECRET_WORDS if secret_words is None else secret_words
        if isinstance(words, (str, bytes)) or any(not isinstance(word, str) for word in words):
            raise TypeError("secret_words must be a sequence of strings")
        self._secret = frozenset(map(_word, words))
        self._enabled = enabled

    def path(self, path: str) -> str:
        """Redact a pathname or route pattern, retaining safe original spelling."""
        if not self._enabled:
            return path
        after = False
        result = []
        for segment in path.split("/"):
            sensitive = False
            for part in _decode(segment).split("/"):
                if not part or _PLACEHOLDER.fullmatch(part):
                    continue
                word = _word(part)
                if word in self._secret:
                    after = True
                elif (word not in _PLAIN) if after else _looks_secret(part):
                    sensitive = True
            result.append(self.PLACEHOLDER if sensitive else segment)
        return "/".join(result)

    def url(self, url: str) -> str:
        """Remove credentials, query and fragment, then redact without reformatting."""
        if not self._enabled:
            return url
        url = re.split(r"[?#]", url, maxsplit=1)[0]
        match = _URL.fullmatch(url)
        return match[1] + match[2] + self.path(match[3]) if match else self.path(url)


def redact_path(path: str, secret_words: Sequence[str] | None = None) -> str:
    """Apply the default or supplied word policy to a pathname."""
    return PathRedactor(secret_words).path(path)


def redact_url(url: str, secret_words: Sequence[str] | None = None) -> str:
    """Apply the default or supplied word policy to a referrer."""
    return PathRedactor(secret_words).url(url)
