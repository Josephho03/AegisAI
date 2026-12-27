"""Hybrid runbook retrieval that runs offline: BM25 plus local LSA embeddings, rank-fused.

LSA (TF-IDF reduced by SVD) is a real but small embedding model. An Ollama embedding model can
replace it by setting the provider; everything else stays the same.
"""

from __future__ import annotations

import hashlib
import math
import re
from collections import Counter
from functools import lru_cache
from pathlib import Path
from typing import Any

import numpy as np
from sklearn.decomposition import TruncatedSVD
from sklearn.feature_extraction.text import TfidfVectorizer
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import Runbook, RunbookVersion
from ..util import new_id, utcnow

_WORD = re.compile(r"[a-z0-9]+")
_STOP = set("a an and are as at be but by can do does for from has have how i if in is it its no not of on or "
            "so that the their then this to was what when which who why will with you".split())


def stem(word: str) -> str:
    """Light suffix stripping, so "verified", "verifies" and "verification" meet at "verify"."""
    for suffix, end in (("ifications", "ify"), ("ification", "ify"), ("ies", "y"), ("ied", "y"), ("ations", "ate"),
                        ("ation", "ate"), ("ings", ""), ("ing", ""), ("ed", ""), ("s", "")):
        if word.endswith(suffix) and len(word) - len(suffix) >= 3 and not word.endswith("ss"):
            word = word[: -len(suffix)] + end
            break
    return word[:-1] if len(word) > 4 and word.endswith("e") else word


def tokens(text: str) -> list[str]:
    words = [w for w in _WORD.findall(text.lower()) if w not in _STOP]
    return [stem(w) for w in words]


def parse_runbook(path: Path) -> dict[str, Any]:
    raw = path.read_text()
    _, head, body = raw.split("---", 2)
    meta = dict(line.split(": ", 1) for line in head.strip().splitlines())
    passages = []
    for part in body.strip().split("## ")[1:]:
        title, _, text = part.partition("\n")
        pid = f"{meta['id']}@{meta['version']}#{title.strip().lower().replace(' ', '-')}"
        passages.append({"id": pid, "section": title.strip(), "text": " ".join(text.split()),
                         "hash": hashlib.sha256(text.encode()).hexdigest()[:16]})
    return {**meta, "version": int(meta["version"]), "content": body.strip(), "passages": passages,
            "source": path.name, "content_hash": hashlib.sha256(raw.encode()).hexdigest()}


def sync_runbooks(db: Session, folder: Path) -> int:
    """Register new runbook versions. An existing version is immutable."""
    count = 0
    for path in sorted((folder / "runbooks").glob("*.md")):
        doc = parse_runbook(path)
        book = db.get(Runbook, doc["id"])
        if book is None:
            book = Runbook(id=doc["id"], title=doc["title"], incident_type=doc["incident_type"],
                           scope=doc.get("scope", "lab"), active_version=doc["version"])
            db.add(book)
            db.flush()
        existing = db.scalar(select(RunbookVersion).where(
            RunbookVersion.runbook_id == doc["id"], RunbookVersion.version == doc["version"]))
        if existing:
            if existing.content_hash != doc["content_hash"]:
                raise RuntimeError(f"{path.name} changed without a new version number")
            continue
        db.add(RunbookVersion(id=new_id("rbv"), runbook_id=doc["id"], version=doc["version"],
                              content=doc["content"], content_hash=doc["content_hash"],
                              passages=doc["passages"], source=doc["source"], created_at=utcnow()))
        book.active_version, book.title = doc["version"], doc["title"]
        count += 1
    return count


class Index:
    def __init__(self, passages: list[dict[str, Any]]):
        self.passages = passages
        docs = [tokens(f"{p['title']} {p['section']} {p['text']}") for p in passages]
        self.counts = [Counter(d) for d in docs]
        self.lengths = [len(d) for d in docs]
        self.average = sum(self.lengths) / len(docs)
        self.df = Counter(w for d in docs for w in set(d))
        self.vectorizer = TfidfVectorizer(tokenizer=tokens, token_pattern=None, ngram_range=(1, 2),
                                          sublinear_tf=True)
        matrix = self.vectorizer.fit_transform([f"{p['title']} {p['section']} {p['text']}" for p in passages])
        self.svd = TruncatedSVD(n_components=min(16, len(docs) - 1), random_state=0)
        self.vectors = self._unit(self.svd.fit_transform(matrix))

    @staticmethod
    def _unit(m: np.ndarray) -> np.ndarray:
        return m / np.maximum(np.linalg.norm(m, axis=1, keepdims=True), 1e-9)

    def bm25(self, query: str) -> np.ndarray:
        n, out = len(self.passages), np.zeros(len(self.passages))
        for word in tokens(query):
            if word in self.df:
                idf = math.log(1 + (n - self.df[word] + 0.5) / (self.df[word] + 0.5))
                for i, counts in enumerate(self.counts):
                    tf = counts[word]
                    out[i] += idf * tf * 2.2 / (tf + 1.2 * (0.25 + 0.75 * self.lengths[i] / self.average))
        return out

    def embedding(self, query: str) -> np.ndarray:
        vector = self._unit(self.svd.transform(self.vectorizer.transform([query])))
        return (self.vectors @ vector.T).ravel()

    def search(self, query: str, k: int = 4, method: str = "hybrid", incident_type: str | None = None
               ) -> list[dict[str, Any]]:
        mask = np.array([incident_type is None or p["incident_type"] in (incident_type, "general")
                         for p in self.passages])
        scores = []
        if method in ("lexical", "hybrid"):
            scores.append(self.bm25(query))
        if method in ("vector", "hybrid"):
            scores.append(self.embedding(query))
        fused = np.zeros(len(self.passages))
        for s in scores:
            s = np.where(mask, s, -np.inf)
            for rank, i in enumerate(np.argsort(-s, kind="stable")):
                if s[i] > 0:
                    fused[i] += 1 / (60 + rank)
        order = [int(i) for i in np.argsort(-fused, kind="stable") if fused[i] > 0][:k]
        return [{**self.passages[i], "score": round(float(fused[i]), 5), "method": method} for i in order]


@lru_cache(maxsize=4)
def _index(key: tuple[str, ...], blob: tuple[tuple[tuple[str, str], ...], ...]) -> Index:
    return Index([dict(p) for p in blob])


def load_index(db: Session, scope: str = "lab") -> Index:
    rows = db.execute(
        select(Runbook, RunbookVersion).join(RunbookVersion, RunbookVersion.runbook_id == Runbook.id)
        .where(Runbook.scope == scope, RunbookVersion.version == Runbook.active_version).order_by(Runbook.id)).all()
    blob = tuple(
        tuple({**p, "title": book.title, "runbook_id": book.id, "incident_type": book.incident_type}.items())
        for book, version in rows for p in version.passages)
    return _index(tuple(v.content_hash for _, v in rows), blob)
