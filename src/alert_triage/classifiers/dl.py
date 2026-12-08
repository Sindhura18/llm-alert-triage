"""Deep-learning classifier: a small convolutional network over feature tokens.

Same input as the ML classifier (``features.to_document``), but the tokens
are embedded and passed through parallel 1-D convolutions (widths 2, 3 and 4),
so the network can learn short token patterns such as
``user_service src_external`` without hand-made bigrams. It trains on a CPU
in seconds.

Explanations use occlusion: each token is removed in turn and the tokens
whose removal lowers the chosen label's probability most are reported. This
works for any model, not just this one.

Requires the ``dl`` extra (PyTorch).
"""

from __future__ import annotations

import os
import random
from collections import Counter
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from alert_triage.classifiers.base import Classifier
from alert_triage.config import TriageContext
from alert_triage.features import to_document
from alert_triage.models import Alert, Label, Verdict

DEFAULT_MODEL_PATH = Path("models/dl.pt")
FORMAT_VERSION = 1
PAD, UNK = "<pad>", "<unk>"
LABELS: tuple[Label, ...] = tuple(Label)


def _torch() -> Any:
    try:
        import torch
    except ImportError as exc:  # pragma: no cover - depends on environment
        raise ImportError('the dl classifier needs PyTorch: pip install -e ".[dl]"') from exc
    return torch


@dataclass(frozen=True)
class DLConfig:
    max_len: int = 64
    embed_dim: int = 48
    channels: int = 32
    widths: tuple[int, ...] = (2, 3, 4)
    hidden: int = 64
    dropout: float = 0.3
    epochs: int = 8
    batch_size: int = 64
    lr: float = 2e-3
    min_freq: int = 2


def _build_network(vocab_size: int, cfg: DLConfig) -> Any:
    torch = _torch()
    nn = torch.nn

    class TextCNN(nn.Module):  # type: ignore[misc,name-defined]
        def __init__(self) -> None:
            super().__init__()
            self.embed = nn.Embedding(vocab_size, cfg.embed_dim, padding_idx=0)
            self.convs = nn.ModuleList(
                nn.Conv1d(cfg.embed_dim, cfg.channels, w, padding=w - 1) for w in cfg.widths
            )
            self.head = nn.Sequential(
                nn.Dropout(cfg.dropout),
                nn.Linear(cfg.channels * len(cfg.widths), cfg.hidden),
                nn.ReLU(),
                nn.Dropout(cfg.dropout),
                nn.Linear(cfg.hidden, len(LABELS)),
            )

        def forward(self, ids: Any) -> Any:
            x = self.embed(ids).transpose(1, 2)  # (batch, embed, seq)
            pooled = [torch.relu(conv(x)).amax(dim=2) for conv in self.convs]
            return self.head(torch.cat(pooled, dim=1))

    return TextCNN()


class DLClassifier(Classifier):
    name = "dl"

    def __init__(
        self,
        network: Any,
        vocab: list[str],
        config: DLConfig,
        context: TriageContext | None = None,
    ) -> None:
        self.network = network.eval()
        self.vocab = vocab
        self.index = {tok: i for i, tok in enumerate(vocab)}
        self.config = config
        self.context = context or TriageContext()

    # -- encoding ---------------------------------------------------------------

    def tokens(self, alert: Alert) -> list[str]:
        return to_document(alert, self.context).split()[: self.config.max_len]

    def encode(self, token_lists: Sequence[list[str]]) -> Any:
        torch = _torch()
        unk = self.index[UNK]
        width = max(4, max((len(t) for t in token_lists), default=1))
        rows = [[self.index.get(t, unk) for t in toks] for toks in token_lists]
        return torch.tensor([r + [0] * (width - len(r)) for r in rows], dtype=torch.long)

    # -- training and persistence -------------------------------------------------

    @classmethod
    def train(
        cls,
        alerts: Sequence[Alert],
        labels: Sequence[Label],
        context: TriageContext | None = None,
        seed: int = 0,
        config: DLConfig | None = None,
    ) -> DLClassifier:
        torch = _torch()
        cfg = config or DLConfig()
        ctx = context or TriageContext()
        random.seed(seed)
        torch.manual_seed(seed)

        docs = [to_document(a, ctx).split()[: cfg.max_len] for a in alerts]
        counts = Counter(tok for doc in docs for tok in doc)
        vocab = [PAD, UNK, *sorted(t for t, n in counts.items() if n >= cfg.min_freq)]
        model = cls(_build_network(len(vocab), cfg), vocab, cfg, ctx)

        y = torch.tensor([LABELS.index(lab) for lab in labels], dtype=torch.long)
        freq = torch.bincount(y, minlength=len(LABELS)).float().clamp(min=1)
        loss_fn = torch.nn.CrossEntropyLoss(weight=freq.sum() / (len(LABELS) * freq))
        optimiser = torch.optim.Adam(model.network.parameters(), lr=cfg.lr)

        order = list(range(len(docs)))
        model.network.train()
        for _ in range(cfg.epochs):
            random.shuffle(order)
            for start in range(0, len(order), cfg.batch_size):
                batch = order[start : start + cfg.batch_size]
                ids = model.encode([docs[i] for i in batch])
                optimiser.zero_grad()
                loss = loss_fn(model.network(ids), y[batch])
                loss.backward()
                optimiser.step()
        model.network.eval()
        return model

    def save(self, path: Path | str) -> None:
        torch = _torch()
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        cfg = asdict(self.config)
        cfg["widths"] = list(self.config.widths)
        torch.save(
            {
                "format": FORMAT_VERSION,
                "vocab": self.vocab,
                "config": cfg,
                "state_dict": self.network.state_dict(),
            },
            path,
        )

    @classmethod
    def load(
        cls, path: Path | str | None = None, context: TriageContext | None = None
    ) -> DLClassifier:
        """Load a model saved by :meth:`save`. Uses ``weights_only`` loading,
        so the file cannot run code."""
        torch = _torch()
        if path is None:
            path = os.environ.get("TRIAGE_DL_MODEL") or DEFAULT_MODEL_PATH
        path = Path(path)
        if not path.exists():
            raise FileNotFoundError(f"{path} not found; train one with: alert-triage train dl")
        bundle = torch.load(path, weights_only=True)
        if bundle.get("format") != FORMAT_VERSION:
            raise ValueError(f"{path} has format {bundle.get('format')}, expected {FORMAT_VERSION}")
        raw = dict(bundle["config"])
        raw["widths"] = tuple(raw["widths"])
        cfg = DLConfig(**raw)
        network = _build_network(len(bundle["vocab"]), cfg)
        network.load_state_dict(bundle["state_dict"])
        return cls(network, list(bundle["vocab"]), cfg, context)

    # -- inference ------------------------------------------------------------------

    def probabilities(self, token_lists: Sequence[list[str]]) -> Any:
        torch = _torch()
        with torch.no_grad():
            return torch.softmax(self.network(self.encode(token_lists)), dim=1)

    def classify(self, alert: Alert) -> Verdict:
        return self.classify_batch([alert])[0]

    def classify_batch(self, alerts: Sequence[Alert]) -> list[Verdict]:
        if not alerts:
            return []
        token_lists = [self.tokens(a) for a in alerts]
        probs = self.probabilities(token_lists)
        verdicts = []
        for toks, row in zip(token_lists, probs, strict=True):
            best = int(row.argmax())
            signals = self.explain(toks, best, float(row[best]))
            verdicts.append(
                Verdict(
                    LABELS[best], f"top signals: {', '.join(signals)}", float(row[best]), self.name
                )
            )
        return verdicts

    def explain(self, tokens: list[str], class_index: int, base: float, k: int = 3) -> list[str]:
        """Occlusion: tokens whose removal lowers the chosen probability most."""
        if len(tokens) < 2:
            return tokens or ["none"]
        occluded = [tokens[:i] + tokens[i + 1 :] for i in range(len(tokens))]
        drops = base - self.probabilities(occluded)[:, class_index]
        ranked = sorted(zip(drops.tolist(), tokens, strict=True), reverse=True)
        seen: list[str] = []
        for drop, tok in ranked:
            if drop <= 0 or len(seen) == k:
                break
            if tok not in seen:
                seen.append(tok)
        return seen or ["none"]
