"""Atomic zero-downtime worker TLS certificate rotation & mTLS readiness helpers.

Rotation protocol (fail-closed, zero config corruption):
  1. Stage:    ``POST /tls/rotate {"action": "stage"}`` over the existing pinned TLS channel.
               Pre-rotation workers that return HTTP 404/501 degrade gracefully with status
               ``"unsupported_pre_rotation_worker"`` without touching ``cluster.json``.
  2. Activate: ``POST /tls/rotate {"action": "activate", "expected_fingerprint": new_fp}``
               swaps the worker's live ``SSLContext`` atomically (preserving ``prev/`` backup).
  3. Verify:   ``GET /health`` over a fresh TLS connection pinned strictly to ``new_fp`` BEFORE
               modifying ``config/cluster.json``.
  4. Commit:   Atomically persist ``node.tls_fingerprint = new_fp`` to ``cluster.json``.
  5. Rollback: If step 3 or step 4 fails, invoke ``POST /tls/rotate {"action": "rollback"}``
               so the worker restores ``prev/`` and ``cluster.json`` stays untouched.
"""

from __future__ import annotations

import hmac
import http.client
import inspect
import json
import logging
import socket
import urllib.error
from dataclasses import replace
from pathlib import Path
from typing import Any, Callable

from .auth import read_json_object_bounded, safe_json_dumps
from .config import (
    ClusterConfig,
    NodeConfig,
    format_host_port,
    load_config,
    save_config,
    validate_tls_fingerprint,
)
from .workertls import (
    MODE_TLS,
    TLSIdentityError,
    build_worker_opener,
    load_master_client_identity,
    node_transport_summary,
    pin_node_fingerprint,
    short_fingerprint,
    worker_request,
    worker_transport_policy,
)

LOG = logging.getLogger("phonecluster.tls_rotate")

_MAX_ROTATE_RESP_BYTES = 128 * 1024
_MAX_HEALTH_RESP_BYTES = 256 * 1024


def _read_http_error(exc: urllib.error.HTTPError, limit: int = 4096) -> str:
    try:
        raw = exc.read(limit)
        return raw.decode("utf-8", errors="replace") if isinstance(raw, (bytes, bytearray)) else str(raw or "")
    except (OSError, http.client.HTTPException):
        return ""
    finally:
        try:
            exc.close()
        except OSError:
            pass


def _resolve_endpoint(controller: Any, node: NodeConfig) -> tuple[str, int, str]:
    transport = getattr(controller, "transport", None)
    if transport is not None and hasattr(transport, "control_endpoint"):
        return transport.control_endpoint(node)
    return node.host, int(node.worker_port), "primary"


def _build_rotation_opener(
    config: ClusterConfig,
    *,
    tls_dir: str | Path | None = None,
    opener: Any | None = None,
) -> Any:
    if opener is not None:
        return opener
    if getattr(getattr(config, "network", None), "require_mtls", False):
        try:
            master_id = load_master_client_identity(tls_dir)
        except TLSIdentityError:
            master_id = None
        if master_id is not None:
            return build_worker_opener(
                allow_plaintext=False,
                client_cert_path=master_id.cert_path,
                client_key_path=master_id.key_path,
            )
    return build_worker_opener(allow_plaintext=False)


def _post_rotate(
    controller: Any,
    node: NodeConfig,
    host: str,
    port: int,
    payload: dict[str, Any],
    *,
    opener: Any,
    timeout_sec: float,
    path: str = "/tls/rotate",
) -> tuple[int, dict[str, Any], str]:
    """Send an authenticated POST strictly over pinned TLS."""
    body = safe_json_dumps(payload).encode("utf-8")
    headers = controller._headers_for(node, "POST", path, body)
    headers["Content-Type"] = "application/json"
    req = worker_request(
        node,
        host,
        port,
        path,
        data=body,
        headers=headers,
        method="POST",
        require_tls=True,
    )
    try:
        with opener.open(req, timeout=timeout_sec) as resp:
            data = read_json_object_bounded(resp, _MAX_ROTATE_RESP_BYTES, deadline_sec=timeout_sec)
            return int(getattr(resp, "status", 200)), data, ""
    except urllib.error.HTTPError as exc:
        err_text = _read_http_error(exc)
        parsed: dict[str, Any] = {}
        try:
            obj = json.loads(err_text)
            if isinstance(obj, dict):
                parsed = obj
        except (ValueError, RecursionError):
            pass
        detail = str(parsed.get("error") or err_text or f"HTTP {exc.code}")[:300]
        return int(exc.code), parsed, detail
    except (
        urllib.error.URLError,
        http.client.HTTPException,
        socket.timeout,
        OSError,
        ValueError,
        OverflowError,
    ) as exc:
        return 0, {}, str(exc)


def verify_worker_health(
    controller: Any,
    node: NodeConfig,
    host: str,
    port: int,
    *,
    expected_fingerprint: str,
    opener: Any,
    timeout_sec: float = 10.0,
) -> tuple[bool, dict[str, Any], str]:
    """Verify `GET /health` against `expected_fingerprint` without mutating cluster config."""
    clean_fp = validate_tls_fingerprint(expected_fingerprint)
    if not clean_fp:
        return False, {}, "Invalid expected TLS fingerprint for health verification"
    probe_node = replace(node, tls_fingerprint=clean_fp, legacy_http=False)
    headers = controller._headers_for(probe_node, "GET", "/health")
    req = worker_request(
        probe_node,
        host,
        port,
        "/health",
        headers=headers,
        method="GET",
        require_tls=True,
    )
    try:
        with opener.open(req, timeout=timeout_sec) as resp:
            status = int(getattr(resp, "status", 200))
            if status != 200:
                return False, {}, f"Worker /health returned HTTP {status}"
            data = read_json_object_bounded(resp, _MAX_HEALTH_RESP_BYTES, deadline_sec=timeout_sec)
    except urllib.error.HTTPError as exc:
        err_body = _read_http_error(exc, 2048)[:200]
        return False, {}, f"Worker /health returned HTTP {exc.code}: {err_body}"
    except (
        urllib.error.URLError,
        http.client.HTTPException,
        socket.timeout,
        OSError,
        ValueError,
        OverflowError,
    ) as exc:
        return False, {}, str(exc)

    reported_id = str(data.get("node_id") or "").strip()
    if reported_id and reported_id != node.id:
        return False, data, f"Worker /health reported unexpected node_id '{reported_id}' (expected '{node.id}')"
    tls_info = data.get("tls") if isinstance(data.get("tls"), dict) else {}
    reported_fp = str(tls_info.get("fingerprint_sha256") or "").strip()
    if reported_fp and not hmac.compare_digest(reported_fp.lower(), clean_fp):
        return (
            False,
            data,
            f"Worker /health reported tls.fingerprint_sha256={short_fingerprint(reported_fp)} "
            f"instead of expected {short_fingerprint(clean_fp)}",
        )
    return True, data, ""


def _invoke_save_config_fn(
    save_config_fn: Callable[..., Any],
    config: ClusterConfig,
    config_path: Path | None,
) -> None:
    """Invoke `save_config_fn` supporting 0-arg (`lambda: save_config(...)`), 1-arg, or 2-arg signatures."""
    sig = inspect.signature(save_config_fn)
    positional = [
        p
        for p in sig.parameters.values()
        if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
    ]
    has_varargs = any(p.kind == inspect.Parameter.VAR_POSITIONAL for p in sig.parameters.values())
    required = [p for p in positional if p.default is inspect.Parameter.empty]
    if len(required) == 0 and (len(positional) == 0 and not has_varargs):
        save_config_fn()
    elif len(required) <= 1 and (len(positional) == 1 or config_path is None):
        if len(positional) == 0 and not has_varargs:
            save_config_fn()
        else:
            save_config_fn(config)
    else:
        save_config_fn(config, config_path)


def _commit_new_fingerprint(
    controller: Any,
    node: NodeConfig,
    new_fp: str,
    *,
    config_path: str | Path | None,
    save_config_fn: Callable[..., Any] | None,
) -> None:
    """Atomically update `node.tls_fingerprint` in memory and commit to disk (restores memory on failure)."""
    cfg_lock = getattr(controller, "config_lock", None)
    old_fp = node.tls_fingerprint
    old_legacy = node.legacy_http

    def _set_mem(fp: str, legacy: bool) -> None:
        if cfg_lock is not None:
            with cfg_lock:
                node.tls_fingerprint = fp
                node.legacy_http = legacy
        else:
            node.tls_fingerprint = fp
            node.legacy_http = legacy

    _set_mem(new_fp, False)
    try:
        cfg_p = Path(config_path) if config_path is not None else None
        if save_config_fn is not None:
            _invoke_save_config_fn(save_config_fn, controller.config, cfg_p)
        elif cfg_p is not None:
            src = getattr(controller.config, "_source", None)
            expanded = cfg_p.expanduser()
            resolved_same = False
            if src is not None and not expanded.is_symlink():
                try:
                    resolved_same = src[0] == (expanded.parent.resolve() / expanded.name)
                except OSError:
                    resolved_same = False
            if resolved_same or not expanded.exists():
                save_config(controller.config, cfg_p)
            else:
                pin_node_fingerprint(cfg_p, node.id, new_fp)
                try:
                    refreshed = load_config(cfg_p)
                    controller.config._source = refreshed._source
                except Exception:
                    pass
    except Exception:
        _set_mem(old_fp, old_legacy)
        raise


def _attempt_rollback(
    controller: Any,
    node: NodeConfig,
    host: str,
    port: int,
    *,
    old_fp: str,
    new_fp: str,
    opener: Any,
    timeout_sec: float,
) -> tuple[bool, str]:
    """Call POST /tls/rotate {action: rollback} trying the newly activated pin first, then old pin."""
    new_node = replace(node, tls_fingerprint=new_fp, legacy_http=False)
    code, data, err = _post_rotate(
        controller,
        new_node,
        host,
        port,
        {"action": "rollback"},
        opener=opener,
        timeout_sec=timeout_sec,
    )
    if code == 200 and data.get("rolled_back"):
        rb_fp = str(data.get("fingerprint") or "").strip().lower()
        if not rb_fp or hmac.compare_digest(rb_fp, old_fp):
            return True, ""
        return False, f"Worker rolled back to unexpected fingerprint {short_fingerprint(rb_fp)}"

    # Fallback: if worker never actually swapped contexts, confirm it still serves old_fp
    old_node = replace(node, tls_fingerprint=old_fp, legacy_http=False)
    ok_old, _h, old_err = verify_worker_health(
        controller,
        old_node,
        host,
        port,
        expected_fingerprint=old_fp,
        opener=opener,
        timeout_sec=min(timeout_sec, 5.0),
    )
    if ok_old:
        return True, ""
    code2, data2, err2 = _post_rotate(
        controller,
        old_node,
        host,
        port,
        {"action": "rollback"},
        opener=opener,
        timeout_sec=timeout_sec,
    )
    if code2 == 200 and data2.get("rolled_back"):
        return True, ""
    return False, f"rollback via new cert failed ({err or f'HTTP {code}'}); old cert probe failed ({old_err}; {err2})"


def rotate_worker_tls(
    controller: Any,
    *,
    node_id: str | None = None,
    rotate_all: bool = False,
    dry_run: bool = False,
    config_path: str | Path | None = None,
    save_config_fn: Callable[..., Any] | None = None,
    timeout_sec: float = 15.0,
    opener: Any | None = None,
    tls_dir: str | Path | None = None,
    health_check_fn: Callable[..., tuple[bool, dict[str, Any], str]] | None = None,
) -> dict[str, Any]:
    """Atomically rotate pinned worker TLS certificate(s) with verification & automatic rollback.

    Parameters
    ----------
    controller:
        :class:`~phonecluster.master.MasterController` holding cluster config and HMAC auth.
    node_id:
        Target a specific node ID (mutually exclusive with omitting both ``node_id`` and ``rotate_all``).
    rotate_all:
        Rotate every pinned node in ``controller.config.nodes`` (unpinned/plain-HTTP nodes are
        skipped cleanly with a warning).
    dry_run:
        Validate target eligibility and return planned rotation steps without mutating workers
        or ``cluster.json``.
    config_path:
        Optional path to ``config/cluster.json`` for atomic persistence when ``save_config_fn`` is not set.
    save_config_fn:
        Optional persistence callback (e.g. ``lambda: save_config(ctrl.config, cfg_path)`` or ``save_config``).
    """
    if not node_id and not rotate_all:
        raise ValueError("Specify either node_id or rotate_all=True.")

    cfg_lock = getattr(controller, "config_lock", None)
    if cfg_lock is not None:
        with cfg_lock:
            targets = [controller.config.get_node(node_id)] if node_id else list(controller.config.nodes)
    else:
        targets = [controller.config.get_node(node_id)] if node_id else list(controller.config.nodes)

    eff_opener = _build_rotation_opener(controller.config, tls_dir=tls_dir, opener=opener)
    verify_fn = health_check_fn if health_check_fn is not None else verify_worker_health

    results: list[dict[str, Any]] = []
    rotated_count = 0
    skipped_count = 0
    unsupported_count = 0
    failed_count = 0
    rolled_back_count = 0

    for node in targets:
        ctl_host, ctl_port, _plane = _resolve_endpoint(controller, node)
        endpoint = format_host_port(ctl_host, ctl_port)
        policy = worker_transport_policy(node, ctl_host)
        if policy.mode != MODE_TLS or not policy.fingerprint:
            skipped_count += 1
            results.append(
                {
                    "node_id": node.id,
                    "endpoint": endpoint,
                    "status": "skipped_unpinned",
                    "rotated": False,
                    "skipped": True,
                    "transport_mode": policy.mode,
                    "warning": (
                        f"Node '{node.id}' does not use pinned TLS (mode={policy.mode}); skipping rotation. "
                        f"Pin its certificate with `pc sync` or `pc tls pin {node.id}` first."
                    ),
                }
            )
            continue

        old_fp = policy.fingerprint
        if dry_run:
            results.append(
                {
                    "node_id": node.id,
                    "endpoint": endpoint,
                    "status": "dry_run",
                    "rotated": False,
                    "current_fingerprint": old_fp,
                    "planned_steps": [
                        f"1. POST https://{endpoint}/tls/rotate {{\"action\": \"stage\"}} over pinned TLS ({short_fingerprint(old_fp)}...)",
                        f"2. POST https://{endpoint}/tls/rotate {{\"action\": \"activate\"}} to hot-swap worker SSLContext",
                        f"3. Verify GET https://{endpoint}/health pinned strictly to the newly staged fingerprint",
                        "4. Atomically update node.tls_fingerprint in cluster.json (or rollback worker on failure)",
                    ],
                }
            )
            continue

        # Step 1: Stage candidate cert/key over existing pinned TLS
        stage_code, stage_data, stage_err = _post_rotate(
            controller,
            node,
            ctl_host,
            ctl_port,
            {"action": "stage"},
            opener=eff_opener,
            timeout_sec=timeout_sec,
        )
        if stage_code in (404, 501):
            unsupported_count += 1
            results.append(
                {
                    "node_id": node.id,
                    "endpoint": endpoint,
                    "status": "unsupported_pre_rotation_worker",
                    "rotated": False,
                    "rolled_back": False,
                    "current_fingerprint": old_fp,
                    "http_status": stage_code,
                    "error": f"Worker '{node.id}' returned HTTP {stage_code} on POST /tls/rotate.",
                    "guidance": (
                        "This worker is running a pre-rotation release. Update it with `pc sync` "
                        "(or `pc auto-update run`) to enable live zero-downtime TLS certificate rotation."
                    ),
                }
            )
            continue

        if stage_code != 200 or not stage_data.get("staged"):
            failed_count += 1
            results.append(
                {
                    "node_id": node.id,
                    "endpoint": endpoint,
                    "status": "stage_failed",
                    "rotated": False,
                    "rolled_back": False,
                    "current_fingerprint": old_fp,
                    "http_status": stage_code,
                    "error": stage_err or str(stage_data.get("error") or "Worker refused TLS rotation stage"),
                }
            )
            continue

        try:
            new_fp = validate_tls_fingerprint(stage_data.get("new_fingerprint"))
        except ValueError as exc:
            new_fp = ""
            stage_err = str(exc)
        if not new_fp or hmac.compare_digest(new_fp, old_fp):
            failed_count += 1
            results.append(
                {
                    "node_id": node.id,
                    "endpoint": endpoint,
                    "status": "stage_failed",
                    "rotated": False,
                    "rolled_back": False,
                    "current_fingerprint": old_fp,
                    "error": stage_err or "Worker returned an invalid or unchanged staged TLS fingerprint.",
                }
            )
            continue

        # Step 2: Activate staged cert/key on the live worker
        act_code, act_data, act_err = _post_rotate(
            controller,
            node,
            ctl_host,
            ctl_port,
            {"action": "activate", "expected_fingerprint": new_fp},
            opener=eff_opener,
            timeout_sec=timeout_sec,
        )
        if act_code != 200 or not act_data.get("activated"):
            rb_ok, rb_err = _attempt_rollback(
                controller,
                node,
                ctl_host,
                ctl_port,
                old_fp=old_fp,
                new_fp=new_fp,
                opener=eff_opener,
                timeout_sec=timeout_sec,
            )
            if rb_ok:
                rolled_back_count += 1
            else:
                failed_count += 1
            results.append(
                {
                    "node_id": node.id,
                    "endpoint": endpoint,
                    "status": "rolled_back" if rb_ok else "activate_failed",
                    "rotated": False,
                    "rolled_back": rb_ok,
                    "current_fingerprint": old_fp,
                    "attempted_fingerprint": new_fp,
                    "http_status": act_code,
                    "error": act_err or str(act_data.get("error") or "Worker TLS activation failed"),
                    **({"rollback_error": rb_err} if rb_err else {}),
                }
            )
            continue

        # Step 3: Verify GET /health over NEW fingerprint BEFORE touching cluster.json
        health_ok, _health_data, health_err = verify_fn(
            controller,
            node,
            ctl_host,
            ctl_port,
            expected_fingerprint=new_fp,
            opener=eff_opener,
            timeout_sec=timeout_sec,
        )
        if not health_ok:
            rb_ok, rb_err = _attempt_rollback(
                controller,
                node,
                ctl_host,
                ctl_port,
                old_fp=old_fp,
                new_fp=new_fp,
                opener=eff_opener,
                timeout_sec=timeout_sec,
            )
            if rb_ok:
                rolled_back_count += 1
            else:
                failed_count += 1
            results.append(
                {
                    "node_id": node.id,
                    "endpoint": endpoint,
                    "status": "rolled_back" if rb_ok else "rollback_failed",
                    "rotated": False,
                    "rolled_back": rb_ok,
                    "current_fingerprint": old_fp,
                    "attempted_fingerprint": new_fp,
                    "error": f"Post-activation /health verification failed with new certificate: {health_err}",
                    **({"rollback_error": rb_err} if rb_err else {}),
                }
            )
            continue

        # Step 4: Atomically commit new fingerprint to cluster.json
        try:
            _commit_new_fingerprint(
                controller,
                node,
                new_fp,
                config_path=config_path,
                save_config_fn=save_config_fn,
            )
        except Exception as exc:
            rb_ok, rb_err = _attempt_rollback(
                controller,
                node,
                ctl_host,
                ctl_port,
                old_fp=old_fp,
                new_fp=new_fp,
                opener=eff_opener,
                timeout_sec=timeout_sec,
            )
            if rb_ok:
                rolled_back_count += 1
            else:
                failed_count += 1
            results.append(
                {
                    "node_id": node.id,
                    "endpoint": endpoint,
                    "status": "rolled_back" if rb_ok else "rollback_failed",
                    "rotated": False,
                    "rolled_back": rb_ok,
                    "current_fingerprint": old_fp,
                    "attempted_fingerprint": new_fp,
                    "error": f"Failed committing rotated TLS fingerprint to cluster config: {exc}",
                    **({"rollback_error": rb_err} if rb_err else {}),
                }
            )
            continue

        rotated_count += 1
        results.append(
            {
                "node_id": node.id,
                "endpoint": endpoint,
                "status": "rotated",
                "rotated": True,
                "rolled_back": False,
                "previous_fingerprint": old_fp,
                "new_fingerprint": new_fp,
                "current_fingerprint": new_fp,
            }
        )

    return {
        "ok": failed_count == 0 and rolled_back_count == 0,
        "dry_run": bool(dry_run),
        "rotated_count": rotated_count,
        "skipped_count": skipped_count,
        "unsupported_count": unsupported_count,
        "failed_count": failed_count,
        "rolled_back_count": rolled_back_count,
        "results": results,
    }


def enable_mtls_status(
    config: ClusterConfig,
    *,
    tls_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Summarize mutual TLS (mTLS) readiness without mutating certificates or config."""
    net = config.network
    require_mtls = bool(getattr(net, "require_mtls", False))
    require_worker_tls = bool(getattr(net, "require_worker_tls", False))
    configured_fp = str(getattr(net, "master_tls_fingerprint", "") or "").strip().lower()

    identity_error = ""
    master_id = None
    try:
        master_id = load_master_client_identity(tls_dir)
    except TLSIdentityError as exc:
        identity_error = str(exc)

    pinned_nodes: list[str] = []
    unpinned_nodes: list[str] = []
    for n in config.nodes:
        if node_transport_summary(n) == MODE_TLS and n.tls_fingerprint:
            pinned_nodes.append(n.id)
        else:
            unpinned_nodes.append(n.id)

    cert_fp = master_id.fingerprint if master_id is not None else ""
    fp_matches = bool(cert_fp and configured_fp and hmac.compare_digest(cert_fp, configured_fp))

    issues: list[str] = []
    next_steps: list[str] = []
    if identity_error:
        issues.append(identity_error)
        next_steps.append("Inspect or recreate the Master client certificate in ~/.phonecluster/tls/.")
    elif master_id is None:
        issues.append("Master mTLS client certificate (master-client-cert.pem) not created yet.")
        next_steps.append("Generate the Master client identity via `ensure_master_client_identity()` / `pc tls mtls init`.")
    if unpinned_nodes:
        issues.append(f"Node(s) without pinned server TLS: {', '.join(unpinned_nodes)}")
        next_steps.append("Pin all cluster nodes with `pc sync` and enable `pc tls require on` before enforcing mTLS.")
    if configured_fp and cert_fp and not fp_matches:
        issues.append(
            f"Configured network.master_tls_fingerprint ({short_fingerprint(configured_fp)}...) "
            f"does not match local master-client-cert.pem ({short_fingerprint(cert_fp)}...)."
        )
        next_steps.append("Update network.master_tls_fingerprint to match the active Master client certificate.")
    if require_mtls and not require_worker_tls:
        issues.append("network.require_mtls is enabled while network.require_worker_tls is still disabled.")
        next_steps.append("Enable `pc tls require on` so workers refuse plain HTTP alongside mTLS.")

    ready = (
        master_id is not None
        and not identity_error
        and not unpinned_nodes
        and (not configured_fp or fp_matches)
    )
    if require_mtls:
        status = "active" if (ready and require_worker_tls) else "misconfigured"
    else:
        status = "ready" if ready else "not_configured"

    return {
        "require_mtls": require_mtls,
        "require_worker_tls": require_worker_tls,
        "master_client_cert_present": master_id is not None,
        "master_client_cert_path": str(master_id.cert_path) if master_id is not None else "",
        "master_client_fingerprint": cert_fp,
        "configured_master_fingerprint": configured_fp,
        "fingerprint_matches_config": fp_matches if configured_fp else bool(master_id is not None),
        "pinned_nodes": pinned_nodes,
        "unpinned_nodes": unpinned_nodes,
        "ready": ready,
        "status": status,
        "issues": issues,
        "next_steps": next_steps,
    }
