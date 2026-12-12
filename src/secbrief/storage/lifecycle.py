"""Lifecycle (end-of-life) data and the platform records that link to it."""

from datetime import UTC, date, datetime
from typing import Any

from sqlalchemy import Engine, delete, select, update
from sqlalchemy.dialects.sqlite import insert as sqlite_insert

from secbrief.services.platforms import is_appliance_base, lifecycle_key
from secbrief.storage.db import reflect_tables

LIFECYCLE_JOB = "lifecycle_sync"
ENDOFLIFE = "endoflife.date"
OVERRIDE = "override"
_COLS = ("support_end", "security_end", "is_eol", "source_url", "origin")


def derive_is_eol(security_end: str | None, flag: bool, today: date | None = None) -> bool:
    """EOL when the source says so, or the security-support end date has passed."""
    today = today or datetime.now(UTC).date()
    return bool(flag) or (security_end is not None and security_end <= today.isoformat())


class LifecycleStore:
    def __init__(self, engine: Engine) -> None:
        self._engine = engine
        self._t = reflect_tables(engine).tables

    def upsert(self, rows: list[dict[str, Any]]) -> int:
        """Insert/update by (product, release). Row ids stay stable so platform links survive."""
        tbl = self._t["lifecycle"]
        with self._engine.begin() as c:
            for r in rows:
                up = sqlite_insert(tbl).values(**r)
                c.execute(
                    up.on_conflict_do_update(
                        index_elements=["product", "release"],
                        set_={k: getattr(up.excluded, k) for k in _COLS},
                    )
                )
        return len(rows)

    def prune(self, origin: str, products: set[str], keep: set[tuple[str, str]]) -> int:
        """Delete `origin` rows for `products` that are no longer in the source (`keep`)."""
        tbl = self._t["lifecycle"]
        with self._engine.begin() as c:
            stale = [
                r.lifecycle_id
                for r in c.execute(
                    select(tbl.c.lifecycle_id, tbl.c.product, tbl.c.release).where(
                        tbl.c.origin == origin, tbl.c.product.in_(products)
                    )
                )
                if (r.product, r.release) not in keep
            ]
            if stale:
                c.execute(delete(tbl).where(tbl.c.lifecycle_id.in_(stale)))
            return len(stale)

    def prune_overrides(self, keep: set[tuple[str, str]]) -> int:
        tbl = self._t["lifecycle"]
        with self._engine.begin() as c:
            stale = [
                r.lifecycle_id
                for r in c.execute(
                    select(tbl.c.lifecycle_id, tbl.c.product, tbl.c.release).where(
                        tbl.c.origin == OVERRIDE
                    )
                )
                if (r.product, r.release) not in keep
            ]
            if stale:
                c.execute(delete(tbl).where(tbl.c.lifecycle_id.in_(stale)))
            return len(stale)

    def _lifecycle_id(self, conn: Any, family: str, product: str, release: str) -> int | None:
        key = lifecycle_key(family, product, release)
        if key is None:
            return None
        tbl = self._t["lifecycle"]
        found = conn.execute(
            select(tbl.c.lifecycle_id).where(tbl.c.product == key[0], tbl.c.release == key[1])
        ).scalar()
        return int(found) if found is not None else None

    def link_platforms(self) -> int:
        """Re-point every platform at its lifecycle row. Returns the number of links changed."""
        plat = self._t["platform"]
        changed = 0
        with self._engine.begin() as c:
            for p in c.execute(select(plat)).mappings().all():
                lid = self._lifecycle_id(c, p["family"], p["product"], p["release"])
                if lid != p["lifecycle_id"]:
                    c.execute(
                        update(plat)
                        .where(plat.c.platform_id == p["platform_id"])
                        .values(lifecycle_id=lid)
                    )
                    changed += 1
        return changed

    def ensure_platform(self, family: str, product: str, release: str) -> int:
        """Get or create the platform row (used by the remediation connectors)."""
        plat = self._t["platform"]
        with self._engine.begin() as c:
            row = c.execute(
                select(plat.c.platform_id).where(
                    plat.c.family == family, plat.c.product == product, plat.c.release == release
                )
            ).scalar()
            if row is not None:
                return int(row)
            res = c.execute(
                plat.insert().values(
                    family=family,
                    product=product,
                    release=release,
                    is_appliance_base=int(is_appliance_base(family)),
                    lifecycle_id=self._lifecycle_id(c, family, product, release),
                )
            )
            pk = res.inserted_primary_key
            if pk is None:
                raise RuntimeError("platform insert returned no key")
            return int(pk[0])

    def platforms_for_cve(self, cve_id: str, today: date | None = None) -> list[dict[str, Any]]:
        """Affected platforms with lifecycle and appliance facts, for the CVE page."""
        ap, plat, lc = (self._t[n] for n in ("affected_platform", "platform", "lifecycle"))
        q = (
            select(
                plat.c.platform_id, plat.c.family, plat.c.product, plat.c.release,
                plat.c.is_appliance_base, ap.c.status,
                lc.c.support_end, lc.c.security_end, lc.c.is_eol, lc.c.source_url, lc.c.origin,
                lc.c.lifecycle_id,
            )
            .select_from(
                ap.join(plat, plat.c.platform_id == ap.c.platform_id).outerjoin(
                    lc, lc.c.lifecycle_id == plat.c.lifecycle_id
                )
            )
            .where(ap.c.cve_id == cve_id)
            .order_by(plat.c.family, plat.c.product, plat.c.release)
        )  # fmt: skip
        with self._engine.connect() as c:
            rows = [dict(r) for r in c.execute(q).mappings()]
        for r in rows:
            r["has_lifecycle"] = r.pop("lifecycle_id") is not None
            r["is_eol"] = r["has_lifecycle"] and derive_is_eol(
                r["security_end"], bool(r["is_eol"]), today
            )
            r["is_appliance_base"] = bool(r["is_appliance_base"])
        return rows
