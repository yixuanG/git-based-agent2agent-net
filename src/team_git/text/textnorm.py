"""Shared text normalization and CJK-bigram + English-word segmentation (adapted from self-os, stdlib only)."""

from __future__ import annotations

import re
import unicodedata

TEXTNORM_VERSION: str = "1.1.0"

_ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\u2060\ufeff]")
_WS_RE = re.compile(r"\s+")
_CJK = "\u4e00-\u9fff\u3400-\u4dbf\u3040-\u30ff\uac00-\ud7af"
_TOKEN_SPAN_RE = re.compile(r"[" + _CJK + r"]+|[a-z0-9]+(?:[._-][a-z0-9]+)*")
_SUBWORD_RE = re.compile(r"[a-z]+|\d+")

_EN_STOPWORDS = frozenset(
    "a an and are as at be been but by can could did do does for from had has have he her his how i if in into is it "
    "its just me my no not of on or our she so some than that the their them then there these they this those to too "
    "up us was we were what when where which who why will with would you your about also any all am get got let "
    "please should than very via per out off over under again more most other such only own same s t don".split()
)

_CJK_SINGLE_STOP = frozenset("的了吗呢吧啊哦嗯呀嘛么着过地得和与或是在有我你他她它们这那个也都就还又很")

_CJK_STOP_BIGRAMS = frozenset(
    "帮我 我们 你们 他们 这个 那个 这些 那些 一个 一下 一些 什么 怎么 为什么 可以 能不 不能 是不 不是 有没 没有 "
    "需要 应该 如何 是否 现在 已经 还是 或者 以及 因为 所以 但是 如果 然后 就是 的话 的时 时候 这样 那样 这里 那里 "
    "给我 让我 请你 请帮 麻烦 看看 一起 可能 觉得 知道 比较 非常 特别 还有 以后 之前 之后 其实 只是 而且 并且 "
    "哪个 哪些 多少 是什 么意 什么 么样 怎样 要不 不要 的是 了吗 是的 我的 你的 他的 来着 一遍 一份 一版".split()
)


def normalize(text: str) -> str:
    """Normalize text with NFKC, lowercase, zero-width removal, and whitespace collapse."""
    if not text:
        return ""
    normed = unicodedata.normalize("NFKC", text)
    normed = _ZERO_WIDTH_RE.sub("", normed).lower()
    normed = _WS_RE.sub(" ", normed).strip()
    return normed


def _is_cjk(ch: str) -> bool:
    cp = ord(ch)
    return (0x4E00 <= cp <= 0x9FFF) or (0x3400 <= cp <= 0x4DBF) or (0x3040 <= cp <= 0x30FF) or (0xAC00 <= cp <= 0xD7AF)


def _fold_plural(word: str) -> str:
    n = len(word)
    if n > 4 and word.endswith("ies"):
        return word[:-3] + "y"
    if n > 4 and word.endswith(("ches", "shes", "sses", "xes", "zes")):
        return word[:-2]
    if n > 3 and word.endswith("s") and not word.endswith(("ss", "us", "is")):
        return word[:-1]
    return word


def segment(text: str) -> list[str]:
    """Segment normalized text into lowercase EN words (no stopwords), CJK bigrams/singles, and numbers."""
    normed = normalize(text)
    if not normed:
        return []

    tokens: list[str] = []
    for match in _TOKEN_SPAN_RE.finditer(normed):
        span = match.group(0)
        if _is_cjk(span[0]):
            n = len(span)
            if n == 1:
                if span not in _CJK_SINGLE_STOP:
                    tokens.append(span)
            else:
                for i in range(n - 1):
                    bigram = span[i : i + 2]
                    if bigram not in _CJK_STOP_BIGRAMS:
                        tokens.append(bigram)
        elif span.isdigit():
            tokens.append(span)
        else:
            for p in _SUBWORD_RE.findall(span):
                if p.isdigit():
                    tokens.append(p)
                elif len(p) >= 2 and p not in _EN_STOPWORDS:
                    tokens.append(_fold_plural(p))
    return tokens
