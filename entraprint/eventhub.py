"""Consume Entra ID sign-in logs from Azure Event Hubs into rolling JSONL files.

Entra ID diagnostic settings ("Stream to an event hub") send each batch of log
records as one Event Hub message whose body is ``{"records": [...]}``. This
module receives those messages and appends the sign-in records, one per line,
to hourly files ``<out>/signins-YYYYMMDDTHH.jsonl`` keyed on each record's own
time. ``entraprint baseline`` and ``entraprint detect`` read those files.

Requires ``pip install entraprint[eventhub]`` (azure-eventhub, azure-identity,
and azure-eventhub-checkpointstoreblob for durable checkpoints).

Authentication, in order of preference:
* ``--namespace NS.servicebus.windows.net`` with Microsoft Entra auth
  (DefaultAzureCredential: managed identity, workload identity, az login...).
  Grant the identity "Azure Event Hubs Data Receiver" on the event hub.
* ``--connection-string`` or the EVENTHUB_CONNECTION_STRING environment
  variable (a Listen-only shared access policy).

Checkpoints: with ``--checkpoint-account-url`` and ``--checkpoint-container``
(or ``--checkpoint-connection-string``) progress is stored in Blob Storage and
a restart resumes where it stopped; several consumers in one consumer group
then share the partitions. Without a checkpoint store the consumer starts from
``--from`` (``latest`` by default) every time.

Files are flushed before a batch is checkpointed, so a crash can replay a batch
(at-least-once) but never lose one; the parser de-duplicates on sign-in id.
"""
from __future__ import annotations

import json
import os
import threading
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

from .config import ACTIVITY_CATEGORIES, AUDIT_CATEGORIES, KV_CATEGORIES, KV_CONTEXT_CATEGORIES, SIGNIN_CATEGORIES
from .parser import kv_activity_relevant, kv_category, kv_context_relevant, parse_time, records_from_body, st_category


class JsonlSink:
    """Appends sign-in records to hourly JSONL files. Thread-safe (one consumer, many partitions)."""

    def __init__(self, out_dir: str | Path,
                 categories: Iterable[str] = (*SIGNIN_CATEGORIES, *AUDIT_CATEGORIES, *KV_CATEGORIES,
                                              *ACTIVITY_CATEGORIES, *KV_CONTEXT_CATEGORIES),
                 storage: bool | Iterable[str] = True):
        self.out = Path(out_dir)
        self.out.mkdir(parents=True, exist_ok=True)
        # Key Vault AuditEvent and the Activity Log may share the event hub (README, "Azure Key
        # Vault"); categories match case-insensitively, and of the Activity Log only the Key Vault
        # relevant changes are kept (parser.kv_activity_relevant), and of its Security, ServiceHealth,
        # ResourceHealth and Policy records those that concern Key Vault (parser.kv_context_relevant)
        self.categories = {str(c).lower() for c in categories}
        # Azure Storage (storage.py): its resource logs (``storage``: True for Config.st_categories, a list
        # of categories, or False), the storage relevant Activity Log changes and the Defender for Storage,
        # malware scanning, health and policy records that concern storage (parser.st_category)
        if storage is True:
            from .config import ST_CATEGORIES
            storage = ST_CATEGORIES
        self.st_categories = {str(c).lower() for c in storage} if storage else set()
        self.lock = threading.Lock()
        self.stats: Counter[str] = Counter()

    def path_for(self, rec: dict) -> Path:
        props = rec.get("properties") if isinstance(rec.get("properties"), dict) else {}
        ts = (parse_time(props.get("createdDateTime")) or parse_time(rec.get("time"))
              or parse_time(rec.get("TimeGenerated")) or time.time())
        hour = datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y%m%dT%H")
        return self.out / f"signins-{hour}.jsonl"

    def write_bodies(self, bodies: Iterable) -> int:
        """Write the sign-in records of several Event Hub bodies; return how many were kept."""
        by_file: dict[Path, list[str]] = {}
        kept = 0
        for body in bodies:
            try:
                recs = records_from_body(body)
            except (ValueError, UnicodeDecodeError):
                self.stats["bad_messages"] += 1
                continue
            for rec in recs:
                # parser.kv_category: a continuous-export Defender alert has no category (security); an
                # Activity Log record may carry its real category in properties.eventCategory
                cat = kv_category(rec) if isinstance(rec, dict) else ""
                sk = st_category(rec) if self.st_categories and isinstance(rec, dict) else ""
                if sk and (sk != "storage" or cat in self.st_categories):
                    pass
                elif cat not in self.categories or (cat in ACTIVITY_CATEGORIES and not kv_activity_relevant(rec)) \
                        or (cat in KV_CONTEXT_CATEGORIES and not kv_context_relevant(rec)):
                    self.stats["skipped_records"] += 1
                    continue
                by_file.setdefault(self.path_for(rec), []).append(json.dumps(rec, separators=(",", ":")))
                self.stats[rec.get("category") or rec.get("Category") or cat.capitalize()
                           or str(rec.get("eventType") or "StorageContext").rsplit(".", 1)[-1]] += 1
                kept += 1
        with self.lock:
            for path, lines in by_file.items():
                with open(path, "a", encoding="utf-8") as fh:
                    fh.write("\n".join(lines) + "\n")
                    fh.flush()
                    os.fsync(fh.fileno())
        return kept


def _event_body(event) -> str | bytes:
    try:
        return event.body_as_str(encoding="utf-8")
    except (TypeError, ValueError):
        return b"".join(event.body)


def make_client(*, eventhub: str, consumer_group: str = "$Default", namespace: str | None = None,
                connection_string: str | None = None, checkpoint_account_url: str | None = None,
                checkpoint_container: str | None = None,
                checkpoint_connection_string: str | None = None):  # pragma: no cover - needs Azure
    try:
        from azure.eventhub import EventHubConsumerClient
    except ImportError as e:
        raise SystemExit("azure-eventhub is not installed: pip install 'entraprint[eventhub]'") from e

    store = None
    credential = None
    if checkpoint_container and (checkpoint_account_url or checkpoint_connection_string):
        from azure.eventhub.extensions.checkpointstoreblob import BlobCheckpointStore
        if checkpoint_connection_string:
            store = BlobCheckpointStore.from_connection_string(checkpoint_connection_string, checkpoint_container)
        else:
            from azure.identity import DefaultAzureCredential
            credential = DefaultAzureCredential()
            store = BlobCheckpointStore(checkpoint_account_url, checkpoint_container, credential=credential)

    connection_string = connection_string or os.environ.get("EVENTHUB_CONNECTION_STRING")
    if namespace:
        from azure.identity import DefaultAzureCredential
        return EventHubConsumerClient(namespace, eventhub, consumer_group,
                                      credential or DefaultAzureCredential(), checkpoint_store=store)
    if connection_string:
        return EventHubConsumerClient.from_connection_string(
            connection_string, consumer_group=consumer_group, eventhub_name=eventhub, checkpoint_store=store)
    raise SystemExit("give --namespace (Entra auth) or --connection-string / EVENTHUB_CONNECTION_STRING")


def consume(client, sink: JsonlSink, *, starting_position: str = "@latest", max_seconds: float | None = None,
            max_batch_size: int = 300, log=print) -> Counter:
    """Receive until interrupted (or for max_seconds), writing to `sink`."""
    start_pos = "-1" if starting_position in ("earliest", "-1") else "@latest"

    def on_batch(partition_context, events):
        if not events:
            return
        kept = sink.write_bodies(_event_body(e) for e in events)
        partition_context.update_checkpoint(events[-1])
        log(f"partition {partition_context.partition_id}: {len(events)} messages, {kept} sign-ins")

    def on_error(partition_context, error):
        pid = partition_context.partition_id if partition_context else "-"
        log(f"warning: partition {pid}: {error!r}")

    if max_seconds:
        threading.Timer(max_seconds, client.close).start()
    with client:
        client.receive_batch(on_event_batch=on_batch, on_error=on_error, starting_position=start_pos,
                             max_batch_size=max_batch_size, max_wait_time=5)
    return sink.stats
