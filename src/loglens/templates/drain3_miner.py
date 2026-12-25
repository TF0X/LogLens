"""Drain3-backed online template miner with semantic separation & bounded caching."""

from __future__ import annotations

import re
from collections import Counter, OrderedDict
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
_CONFIG_TRIGGERS = ("config", "setting", "feature", "rollout", "env", "changed", "->")

_PLACEHOLDER_TOKEN_RE = re.compile(r"<(?:[A-Z_]+|\*)>")
_DURATION_MS_RE = re.compile(r"(\d+(?:\.\d+)?)ms\b", re.IGNORECASE)
_NUM_SIMPLE_RE = re.compile(r"^-?\d+(?:\.\d+)?(?:ms|s|kb|mb|gb|%)?$", re.IGNORECASE)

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


def _extract_semantic_signature(event: ParsedEvent, *, msg_lower: str | None = None) -> str:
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

    low = msg_lower if msg_lower is not None else event.message.lower()
    for t in _CONFIG_TRIGGERS:
        if t in low:
            if _CONFIG_CHANGE_RE.search(low):
                parts.append("cfg:change")
            break

    matched_kw: list[str] = []
    for kw in _SEMANTIC_ERROR_KEYWORDS:
        if kw in low:
            matched_kw.append(kw)
            if len(matched_kw) == 3:
                break
    if matched_kw:
        matched_kw.sort()
        parts.append("kw:" + ",".join(matched_kw))

    if not parts:
        return "default"
    return "|".join(parts)


# Precompiled trigger-gated masks matching `_build_drain3_config` instructions identically
# while skipping regexes whose literal trigger cannot exist in the message (~5-6x faster).
_M_UUID = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
_M_TS = re.compile(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b")
_M_IP = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b")
_M_REQ_ID = re.compile(r"(?<=request_id=)[^\s,;]+")
_M_SHORT_REQ_ID = re.compile(r"(?<=req_id=)[^\s,;]+")
_M_TRACE_ID = re.compile(r"(?<=trace_id=)[^\s,;]+")
_M_SPAN_ID = re.compile(r"(?<=span_id=)[^\s,;]+")
_M_JOB_ID = re.compile(r"(?<=job_id=)[^\s,;]+")
_M_HEX_0X = re.compile(r"\b0x[0-9a-fA-F]+\b")
_M_HEX_LONG = re.compile(r"\b[0-9a-fA-F]{16,}\b")
_M_NUM_UNIT = re.compile(
    r"(?<![A-Za-z0-9_])(-?\d+(?:\.\d+)?)(?=(?:ns|us|µs|ms|s|m|h|b|kb|mb|gb|tb|%)\b)"
)
_M_NUM = re.compile(r"(?<![A-Za-z0-9_.-])-?\d+(?:\.\d+)?(?![A-Za-z0-9_.-])")
_M_ANY_DIGIT = re.compile(r"\d")


def fast_mask_message(text: str, prefix: str = "<", suffix: str = ">") -> str:
    """Exact trigger-gated equivalent of Drain3 `LogMasker.mask()`."""
    if not text:
        return text
    has_digit = _M_ANY_DIGIT.search(text) is not None
    out = text
    t_len = len(out)
    if t_len >= 36 and "-" in out:
        out = _M_UUID.sub(f"{prefix}UUID{suffix}", out)
    if has_digit and t_len >= 19 and "-" in out and ":" in out:
        out = _M_TS.sub(f"{prefix}TS{suffix}", out)
    if has_digit and "." in out:
        out = _M_IP.sub(f"{prefix}IP{suffix}", out)
    if "=" in out:
        if "request_id=" in out:
            out = _M_REQ_ID.sub(f"{prefix}ID{suffix}", out)
        if "req_id=" in out:
            out = _M_SHORT_REQ_ID.sub(f"{prefix}ID{suffix}", out)
        if "trace_id=" in out:
            out = _M_TRACE_ID.sub(f"{prefix}ID{suffix}", out)
        if "span_id=" in out:
            out = _M_SPAN_ID.sub(f"{prefix}ID{suffix}", out)
        if "job_id=" in out:
            out = _M_JOB_ID.sub(f"{prefix}ID{suffix}", out)
    if "0x" in out:
        out = _M_HEX_0X.sub(f"{prefix}HEX{suffix}", out)
    if len(out) >= 16:
        out = _M_HEX_LONG.sub(f"{prefix}HEX{suffix}", out)
    if has_digit:
        out = _M_NUM_UNIT.sub(f"{prefix}NUM{suffix}", out)
        out = _M_NUM.sub(f"{prefix}NUM{suffix}", out)
    return out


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
        MaskingInstruction(r"(?<=request_id=)[^\s,;]+", "ID"),
        MaskingInstruction(r"(?<=req_id=)[^\s,;]+", "ID"),
        MaskingInstruction(r"(?<=trace_id=)[^\s,;]+", "ID"),
        MaskingInstruction(r"(?<=span_id=)[^\s,;]+", "ID"),
        MaskingInstruction(r"(?<=job_id=)[^\s,;]+", "ID"),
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
            if "=" in tok:
                key_part = tok.split("=", 1)[0].strip(",;:")
                if key_part:
                    return key_part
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
                if prev == "port":
                    return "port"
                if prev in ("attempt", "retry", "retries"):
                    return "attempt"
            break
        seen += 1
    if _NUM_SIMPLE_RE.match(value):
        return f"num_{slot_idx + 1}"
    return f"p{slot_idx + 1}"


def _build_param_meta(clean_template: str) -> tuple[bool, list[str]]:
    """Precompute template metadata for fast parameter naming & duration check."""
    has_dur_ms = "<*>ms" in clean_template
    # Precompute base name hints for each placeholder slot.
    tokens = clean_template.split()
    slot_names: list[str] = []
    for idx, tok in enumerate(tokens):
        if "<*>" not in tok:
            continue
        if "=" in tok:
            key_part = tok.split("=", 1)[0].strip(",;:")
            if key_part:
                slot_names.append(key_part)
                continue
        lower_tok = tok.lower()
        if lower_tok.endswith(("ms", "ns", "us", "µs")):
            slot_names.append("duration")
        elif lower_tok.endswith(("kb", "mb", "gb", "tb", "bytes")):
            slot_names.append("size")
        elif lower_tok.endswith("%"):
            slot_names.append("percent")
        elif idx > 0:
            prev = tokens[idx - 1].lower().strip(":,;")
            if prev in ("after", "in", "took", "latency"):
                slot_names.append("duration")
            elif prev in ("status", "http", "code"):
                slot_names.append("status_code")
            elif prev == "port":
                slot_names.append("port")
            elif prev in ("attempt", "retry", "retries"):
                slot_names.append("attempt")
            else:
                slot_names.append("")
        else:
            slot_names.append("")
    return has_dur_ms, slot_names


def _extract_positional_values(
    miner: Drain3Core,
    drain_input: str,
    raw_template: str,
) -> list[str]:
    """Use Drain3 parameter extraction to capture concrete dynamic values."""
    try:
        extracted = miner.extract_parameters(raw_template, drain_input, exact_matching=False)
    except Exception:
        return []
    if not extracted:
        return []
    return [str(p.value) for p in extracted]


_SKIP_INLINE_KEYS = frozenset(
    {"level", "service", "app", "host", "namespace", "ns", "pod", "container"}
)


@dataclass
class _ClusterState:
    ref_id: str
    template: str
    raw_template: str
    semantic_signature: str
    has_dur_ms: bool = False
    slot_names: list[str] = field(default_factory=list)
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
    # Optional fast compiled regex for extracting dynamic slots from cached templates.
    fast_extract_re: re.Pattern[str] | None = None
    fast_extract_failed: bool = False


def _compile_template_extractor(raw_template: str) -> re.Pattern[str] | None:
    """Compile a fast anchored regex matching `raw_template` placeholders directly."""
    parts = _PLACEHOLDER_TOKEN_RE.split(raw_template)
    if len(parts) <= 1:
        return None
    regex_pieces = [re.escape(parts[0])]
    for piece in parts[1:]:
        regex_pieces.append(r"(\S+?)")
        regex_pieces.append(re.escape(piece))
    pattern = "^" + "".join(regex_pieces) + "$"
    try:
        return re.compile(pattern)
    except re.error:
        return None


class Drain3TemplateMiner(TemplateMiner):
    """Drain3-based online miner with semantic bucketing & bounded fast-lookup cache."""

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

        # Bounded cache: (semantic_bucket, masked_message) -> cluster_id.
        # Safe for Drain3 because once a masked sequence matches a cluster, Drain3
        # only ever generalizes that cluster; it does not shrink or split it.
        self._cache_max = max(0, self.config.max_template_cache_entries)
        self._template_cache: OrderedDict[tuple[str, str], int] = OrderedDict()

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

    def ingest(
        self,
        event: ParsedEvent,
        *,
        pre_masked: str | None = None,
        pre_bucket: str | None = None,
        ts_iso: str | None = None,
        msg_lower: str | None = None,
    ) -> MiningMatch:
        bucket = (
            pre_bucket
            if pre_bucket is not None
            else _extract_semantic_signature(event, msg_lower=msg_lower)
        )
        miner = self._get_miner(bucket)

        msg = event.message.strip() or event.raw_redacted.strip()
        drain_input = msg[:1024]

        # Pre-mask once (or reuse worker-computed mask) and probe bounded cache
        # before running Drain3 tree traversal.
        cached_cluster_id: int | None = None
        masked_key: tuple[str, str] | None = None
        if self._cache_max > 0:
            masked = pre_masked if pre_masked is not None else fast_mask_message(drain_input)
            masked_key = (bucket, masked)
            cached_cluster_id = self._template_cache.get(masked_key)
            if cached_cluster_id is not None:
                self._template_cache.move_to_end(masked_key)

        if cached_cluster_id is not None:
            cluster_id = cached_cluster_id
            state = self._cluster_states[(bucket, cluster_id)]
            is_new = False
            raw_template = state.raw_template
            clean_template = state.template
        else:
            result = miner.add_log_message(drain_input)
            cluster_id = int(result["cluster_id"])
            raw_template = str(result["template_mined"])
            clean_template = _normalize_template_placeholders(raw_template)
            if masked_key is not None:
                if len(self._template_cache) >= self._cache_max:
                    self._template_cache.popitem(last=False)
                self._template_cache[masked_key] = cluster_id

            key = (bucket, cluster_id)
            state = self._cluster_states.get(key)
            is_new = state is None
            if state is None:
                ref_id = f"E{self._next_ref_num:03d}"
                self._next_ref_num += 1
                has_dur_ms, slot_names = _build_param_meta(clean_template)
                state = _ClusterState(
                    ref_id=ref_id,
                    template=clean_template,
                    raw_template=raw_template,
                    semantic_signature=bucket,
                    has_dur_ms=has_dur_ms,
                    slot_names=slot_names,
                    exception_type=event.exception_type,
                    error_code=event.error_code,
                    has_stack_trace=bool(event.stack_trace),
                    config_change_hint=("cfg:change" in bucket),
                )
                self._cluster_states[key] = state
            elif raw_template != state.raw_template:
                state.template = clean_template
                state.raw_template = raw_template
                state.has_dur_ms, state.slot_names = _build_param_meta(clean_template)
                state.fast_extract_re = None
                state.fast_extract_failed = False

        if not state.exception_type and event.exception_type:
            state.exception_type = event.exception_type
        if not state.error_code and event.error_code:
            state.error_code = event.error_code
        if event.stack_trace:
            state.has_stack_trace = True

        state.count += 1
        state.severity_counts[event.severity] += 1

        ts_val = (
            ts_iso
            if ts_iso is not None
            else (event.timestamp.isoformat() if event.timestamp else event.timestamp_raw)
        )
        if ts_val:
            if state.first_seen is None or ts_val < state.first_seen:
                state.first_seen = ts_val
            if state.last_seen is None or ts_val > state.last_seen:
                state.last_seen = ts_val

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
        inline = event.inline_params
        if inline:
            for k, v in inline.items():
                if k in _SKIP_INLINE_KEYS:
                    continue
                self._update_param(state, k, v)

        # Extract key numeric/structured extras from JSON logs (bounded).
        if event.extra:
            for k, v in list(event.extra.items())[:10]:
                if isinstance(v, (int, float, bool)) or (isinstance(v, str) and len(v) <= 80):
                    self._update_param(state, k, str(v))

        # Fast-path parameter extraction using cached compiled regex before Drain3 fallback.
        positional_vals: list[str] = []
        if "<*>" in clean_template:
            if state.fast_extract_re is None and not state.fast_extract_failed:
                compiled = _compile_template_extractor(raw_template)
                if compiled is None:
                    state.fast_extract_failed = True
                else:
                    state.fast_extract_re = compiled
            if state.fast_extract_re is not None:
                m = state.fast_extract_re.match(drain_input)
                if m is not None:
                    positional_vals = list(m.groups())
                else:
                    positional_vals = _extract_positional_values(miner, drain_input, raw_template)
            else:
                positional_vals = _extract_positional_values(miner, drain_input, raw_template)

        slot_names = state.slot_names
        for idx, pval in enumerate(positional_vals):
            base_name = slot_names[idx] if idx < len(slot_names) else ""
            if not base_name:
                base_name = f"num_{idx + 1}" if _NUM_SIMPLE_RE.match(pval) else f"p{idx + 1}"
            if base_name in inline:
                continue
            self._update_param(state, base_name, pval)

        if state.has_dur_ms and "duration" not in state.params:
            dm = _DURATION_MS_RE.search(drain_input)
            if dm:
                self._update_param(state, "duration", f"{dm.group(1)}ms")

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
