"""BM25 keyword search over the local passage collection."""
import json
import math
import re
from collections import Counter

K1, B = 1.5, 0.75  # standard BM25 settings
STOPWORDS = set("a an and are as at be been but by can do does for from has have how if in into is it its may more no "
                "not of on or other such that the their then there these they this to used using was were what when "
                "which while who will with would you your".split())


def tokens(text):
    """Lower-case words without stopwords; plural, -ing and -ed endings removed."""
    words = []
    for word in re.findall(r"[a-z0-9]+(?:[./-][a-z0-9]+)*", text.lower()):
        if word in STOPWORDS:
            continue
        for ending in ("ing", "ed", "es", "s"):
            if word.endswith(ending) and len(word) - len(ending) >= 4 and not word.endswith("ss"):
                word = word[:-len(ending)]
                break
        words.append(word)
    return words


class KnowledgeIndex:
    def __init__(self, passages):
        self.passages = passages
        self.counts = [Counter(tokens(f"{p['source_title']} {p['text']}")) for p in passages]
        self.lengths = [sum(c.values()) for c in self.counts]
        self.average = sum(self.lengths) / len(passages)
        found_in = Counter(term for counts in self.counts for term in counts)
        self.idf = {t: math.log(1 + (len(passages) - n + 0.5) / (n + 0.5)) for t, n in found_in.items()}

    @classmethod
    def load(cls, path):
        return cls([json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()])

    def search(self, query, top_k):
        terms = set(tokens(query))
        scored = []
        for passage, counts, length in zip(self.passages, self.counts, self.lengths):
            score = sum(self.idf[t] * counts[t] * (K1 + 1) / (counts[t] + K1 * (1 - B + B * length / self.average))
                        for t in terms if counts[t])
            if score > 0:
                scored.append((-score, passage["passage_id"], passage))
        return [{**passage, "relevance": round(-negative, 2)} for negative, _, passage in sorted(scored, key=lambda s: s[:2])[:top_k]]
