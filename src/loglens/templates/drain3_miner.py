"""Drain3-backed online template miner with semantic separation guardrails."""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field

from drain3.masking import LogMasker, MaskingInstruction
from drain3.template_miner import TemplateMiner as Drain3Core
from drain3.template_miner_config import TemplateMinerConfig as Drain3CoreConfig

from loglens.config import TemplateMinerConfig
from loglens.models import EventCluster, ParsedEvent
from loglens.parameters.profiler import ParameterAccumulator
from loglens.templates.base import MiningMatch, TemplateMiner

_CONFIG_CHANGE_RE = re.compile(
    r"(?i)\b(?:config(?:uration)?\s+(?:change|changed|updated|reload(?:ed)?)|"
    r"setting\s+updated|feature\s+flag|rollout|env\s+var|reloading\s+config|"
    r"changed\s+from\s+\S+\s+to\s+\S+|->)\b"
)

# Normalized token patterns for extracting positional parameters back from Drain3 templates.
_PLACEHOLDER_TOKEN_RE = re.compile(r"<(?:[A-Z_]+|\*)>")

# Common semantic error phrase tokens to prevent distinct error causes from collapsing.
_SEMANTIC_ERROR_KEYWORDS = (
    "timeout",
    "timed out",
    "exhausted",
    "refused",
    "expired",
    "invalid signature",
    "unauthorized",
    "forbidden",
    "not found",
    "oomkilled",
    "crashloopbackoff",
    "imagepullbackoff",
    "deadlock",
    "permission denied",
    "connection reset",
    "dns",
    "certificate",
    "tls",
    "rate limit",
    "quota",
    "disk full",
    "out of memory",
)


def _extract_semantic_signature(event: ParsedEvent) -> str:
    """Build a semantic bucket key so distinct error classes never merge in Drain3."""
    parts: list[str] = []
    if event.exception_type:
        parts.append(f"exc:{event.exception_type}")
    if event.error_code:
        parts.append(f"code:{event.error_code}")
    if event.source_format == "malformed":
        parts.append("fmt:malformed")
    if event.stack_trace:
        parts.append("stack:1")

    msg_lower = event.message.lower()
    if _CONFIG_CHANGE_RE.search(msg_lower):
        parts.append("cfg:change")

    # Add semantic keyword discriminator when present so distinct failure modes stay split
    # even when surrounding phrasing matches identically.
    matched_kw = [kw for kw in _SEMANTIC_ERROR_KEYWORDS if kw in msg_lower]
    if matched_kw:
        parts.append("kw:" + ",".join(sorted(matched_kw[:3])))

    if not parts:
        # Bucket by coarse structural domain: HTTP/status-like or default.
        return "default"
    return "|".join(parts)


def _build_drain3_config(cfg: TemplateMinerConfig) -> Drain3CoreConfig:
    dcfg = Drain3CoreConfig()
    dcfg.drain_sim_th = cfg.sim_th
    dcfg.drain_depth = cfg.depth
    dcfg.drain_max_children = cfg.max_children
    dcfg.drain_max_clusters = cfg.max_clusters_per_bucket
    dcfg.parametrize_numeric_tokens = False
    dcfg.profiling_enabled = False
    dcfg.masking_instructions = [
        MaskingInstruction(
            r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b",
            "UUID",
        ),
        MaskingInstruction(
            r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b",
            "TS",
        ),
        MaskingInstruction(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b", "IP"),
        MaskingInstruction(
            r"(?<=request_id=)[^\s,;]+",
            "ID",
        ),
        MaskingInstruction(
            r"(?<=req_id=)[^\s,;]+",
            "ID",
        ),
        MaskingInstruction(
            r"(?<=trace_id=)[^\s,;]+",
            "ID",
        ),
        MaskingInstruction(
            r"(?<=span_id=)[^\s,;]+",
            "ID",
        ),
        MaskingInstruction(
            r"(?<=job_id=)[^\s,;]+",
            "ID",
        ),
        MaskingInstruction(r"\b0x[0-9a-fA-F]+\b", "HEX"),
        MaskingInstruction(r"\b[0-9a-fA-F]{16,}\b", "HEX"),
        MaskingInstruction(
            r"(?<![A-Za-z0-9_])(-?\d+(?:\.\d+)?)(?=(?:ns|us|µs|ms|s|m|h|b|kb|mb|gb|tb|%)\b)",
            "NUM",
        ),
        MaskingInstruction(r"(?<![A-Za-z0-9_.-])-?\d+(?:\.\d+)?(?![A-Za-z0-9_.-])", "NUM"),
    ]
    return dcfg


def _normalize_template_placeholders(template: str) -> str:
    """Convert typed masking tokens to clean `<*>` placeholders for concise output."""
    return _PLACEHOLDER_TOKEN_RE.sub("<*>", template)


def _guess_param_name(template: str, slot_idx: int, value: str) -> str:
    """Infer a friendly parameter name from adjacent template words/units."""
    tokens = template.split()
    seen = 0
    for idx, tok in enumerate(tokens):
        if "<*>" not in tok and not _PLACEHOLDER_TOKEN_RE.search(tok):
            continue
        if seen == slot_idx:
            # Handle key=<*> style.
            if "=" in tok:
                key_part = tok.split("=", 1)[0].strip(",;:")
                if key_part:
                    return key_part
            # Handle <*>ms unit style.
            lower_tok = tok.lower()
            if lower_tok.endswith(("ms", "ns", "us", "µs")):
                return "duration"
            if lower_tok.endswith(("kb", "mb", "gb", "tb", "bytes")):
                return "size"
            if lower_tok.endswith("%"):
                return "percent"
            if idx > 0:
                prev = tokens[idx - 1].lower().strip(":,;")
                if prev in ("after", "in", "took", "latency"):
                    return "duration"
                if prev in ("status", "http", "code"):
                    return "status_code"
                if prev in ("port",):
                    return "port"
                if prev in ("attempt", "retry", "retries"):
                    return "attempt"
            break
        seen += 1
    if re.match(r"^-?\d+(?:\.\d+)?(?:ms|s|kb|mb|gb|%)?$", value, re.IGNORECASE):
        return f"num_{slot_idx + 1}"
    return f"p{slot_idx + 1}"


def _extract_positional_values(
    miner: Drain3Core,
    masked_message: str,
    raw_template: str,
) -> list[str]:
    """Use Drain3 parameter extraction to capture concrete dynamic values."""
    try:
        extracted = miner.extract_parameters(raw_template, masked_message, exact_matching=False)
    except Exception:
        return []
    if not extracted:
        return []
    return [str(p.value) for p in extracted]


@dataclass
class _ClusterState:
    ref_id: str
    template: str
    raw_template: str
    semantic_signature: str
    count: int = 0
    first_seen: str | None = None
    last_seen: str | None = None
    severity_counts: Counter[str] = field(default_factory=Counter)
    services: set[str] = field(default_factory=set)
    hosts: set[str] = field(default_factory=set)
    namespaces: set[str] = field(default_factory=set)
    pods: set[str] = field(default_factory=set)
    containers: set[str] = field(default_factory=set)
    exception_type: str | None = None
    error_code: str | None = None
    has_stack_trace: bool = False
    params: dict[str, ParameterAccumulator] = field(default_factory=dict)
    sample_seqs: list[int] = field(default_factory=list)
    sample_messages: list[str] = field(default_factory=list)
    sample_stack_traces: list[str] = field(default_factory=list)
    request_ids_sample: list[str] = field(default_factory=list)
    trace_ids_sample: list[str] = field(default_factory=list)
    config_change_hint: bool = False


class Drain3TemplateMiner(TemplateMiner):
    """Drain3-based online miner with semantic bucketing and bounded stats."""

    def __init__(self, config: TemplateMinerConfig | None = None) -> None:
        self.config = config or TemplateMinerConfig()
        self._drain_config = _build_drain3_config(self.config)
        self._masker = LogMasker(
            self._drain_config.masking_instructions,
            self._drain_config.mask_prefix,
            self._drain_config.mask_suffix,
        )
        self._bucket_miners: dict[str, Drain3Core] = {}
        self._cluster_states: dict[tuple[str, int], _ClusterState] = {}
        self._next_ref_num = 1

    def _get_miner(self, bucket: str) -> Drain3Core:
        miner = self._bucket_miners.get(bucket)
        if miner is None:
            miner = Drain3Core(persistence_handler=None, config=self._drain_config)
            self._bucket_miners[bucket] = miner
        return miner

    def _record_sample(self, lst: list[str], value: str | None, limit: int) -> None:
        if value and len(lst) < limit and value not in lst:
            lst.append(value)

    def _update_param(self, state: _ClusterState, name: str, value: str) -> None:
        acc = state.params.get(name)
        if acc is None:
            if len(state.params) >= 24:
                return
            acc = ParameterAccumulator(
                name=name,
                max_tracked_values=self.config.max_tracked_param_values,
                max_numeric_reservoir=self.config.max_numeric_reservoir,
            )
            state.params[name] = acc
        acc.add(value)

    def ingest(self, event: ParsedEvent) -> MiningMatch:
        bucket = _extract_semantic_signature(event)
        miner = self._get_miner(bucket)

        msg = event.message.strip() or event.raw_redacted.strip()
        # Keep the line fed to Drain3 bounded so huge messages don't blow up prefix trees.
        drain_input = msg[:1024]
        result = miner.add_log_message(drain_input)
        cluster_id = int(result["cluster_id"])
        raw_template = str(result["template_mined"])
        clean_template = _normalize_template_placeholders(raw_template)

        key = (bucket, cluster_id)
        state = self._cluster_states.get(key)
        is_new = False
        if state is None:
            is_new = True
            ref_id = f"E{self._next_ref_num:03d}"
            self._next_ref_num += 1
            state = _ClusterState(
                ref_id=ref_id,
                template=clean_template,
                raw_template=raw_template,
                semantic_signature=bucket,
                exception_type=event.exception_type,
                error_code=event.error_code,
                has_stack_trace=bool(event.stack_trace),
                config_change_hint=("cfg:change" in bucket),
            )
            self._cluster_states[key] = state
        else:
            state.template = clean_template
            state.raw_template = raw_template
            if not state.exception_type and event.exception_type:
                state.exception_type = event.exception_type
            if not state.error_code and event.error_code:
                state.error_code = event.error_code
            if event.stack_trace:
                state.has_stack_trace = True

        state.count += 1
        state.severity_counts[event.severity] += 1

        ts_iso = event.timestamp.isoformat() if event.timestamp else event.timestamp_raw
        if ts_iso:
            if state.first_seen is None or ts_iso < state.first_seen:
                state.first_seen = ts_iso
            if state.last_seen is None or ts_iso > state.last_seen:
                state.last_seen = ts_iso

        if event.service and len(state.services) < 64:
            state.services.add(event.service)
        if event.host and len(state.hosts) < 64:
            state.hosts.add(event.host)
        if event.namespace and len(state.namespaces) < 32:
            state.namespaces.add(event.namespace)
        if event.pod and len(state.pods) < 64:
            state.pods.add(event.pod)
        if event.container and len(state.containers) < 32:
            state.containers.add(event.container)

        max_samples = self.config.max_samples_per_cluster
        if len(state.sample_seqs) < max_samples:
            state.sample_seqs.append(event.seq)
            state.sample_messages.append(msg[:400])
            if event.stack_trace:
                state.sample_stack_traces.append(event.stack_trace[:1500])

        self._record_sample(state.request_ids_sample, event.request_id, 6)
        self._record_sample(state.trace_ids_sample, event.trace_id, 6)

        # Accumulate structured inline key=value parameters.
        for k, v in event.inline_params.items():
            if k in ("level", "service", "app", "host", "namespace", "ns", "pod", "container"):
                continue
            self._update_param(state, k, v)

        # Also extract key numeric/structured extras from JSON logs (bounded).
        for k, v in list(event.extra.items())[:10]:
            if isinstance(v, (int, float, bool)) or (isinstance(v, str) and len(v) <= 80):
                self._update_param(state, k, str(v))

        # Capture positional dynamic tokens mined by Drain3 (e.g. "3000ms" in "after <*>ms").
        # Wait: pass unmasked text to extract_parameters so concrete numbers/values are recovered.
        positional_vals = _extract_positional_values(miner, drain_input, raw_template)
        for idx, pval in enumerate(positional_vals):
            pname = _guess_param_name(clean_template, idx, pval)
            # Avoid duplicating inline kv params already accumulated above.
            if pname in event.inline_params:
                continue
            self._update_param(state, pname, pval)

        # Track numeric unit values directly if template contains "<*>ms" etc.
        if "<*>ms" in clean_template and "duration" not in state.params:
            m = re.search(r"(\d+(?:\.\d+)?)ms\b", drain_input, re.IGNORECASE)
            if m:
                self._update_param(state, "duration", f"{m.group(1)}ms")

        return MiningMatch(
            ref_id=state.ref_id,
            template=state.template,
            semantic_signature=state.semantic_signature,
            is_new_cluster=is_new,
        )

    def get_clusters(self) -> list[EventCluster]:
        """Return all clusters sorted deterministically by ref_id."""
        clusters: list[EventCluster] = []
        for state in sorted(self._cluster_states.values(), key=lambda s: s.ref_id):
            param_summaries = [
                acc.summarize()
                for _name, acc in sorted(state.params.items(), key=lambda item: item[0])
            ]
            clusters.append(
                EventCluster(
                    ref_id=state.ref_id,
                    template=state.template,
                    semantic_signature=state.semantic_signature,
                    count=state.count,
                    first_seen=state.first_seen,
                    last_seen=state.last_seen,
                    severity_counts=dict(sorted(state.severity_counts.items())),
                    services=sorted(state.services),
                    hosts=sorted(state.hosts),
                    namespaces=sorted(state.namespaces),
                    pods=sorted(state.pods),
                    containers=sorted(state.containers),
                    exception_type=state.exception_type,
                    error_code=state.error_code,
                    has_stack_trace=state.has_stack_trace,
                    parameters=param_summaries,
                    sample_seqs=list(state.sample_seqs),
                    sample_messages=list(state.sample_messages),
                    sample_stack_traces=list(state.sample_stack_traces),
                    request_ids_sample=list(state.request_ids_sample),
                    trace_ids_sample=list(state.trace_ids_sample),
                    config_change_hint=state.config_change_hint,
                )
            )
        return clusters
