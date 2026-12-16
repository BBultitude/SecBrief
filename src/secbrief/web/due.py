"""KEV due dates: CISA's recommended remediation date, shown as a guide (TASK-034, TASK-035)."""

from datetime import date

from secbrief.storage.datasets import SOON_DAYS


def due_status(due: str | None, today: date) -> dict[str, str] | None:
    """How a KEV due date ('YYYY-MM-DD') stands against `today`; None if there is no valid date."""
    try:
        days = (date.fromisoformat(due or "") - today).days
    except ValueError:
        return None
    unit = "day" if abs(days) == 1 else "days"
    if days < 0:
        return {"kind": "overdue", "label": f"{-days} {unit} overdue"}
    kind = "soon" if days <= SOON_DAYS else "later"
    return {"kind": kind, "label": "Due today" if days == 0 else f"Due in {days} {unit}"}
