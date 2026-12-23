"""Billing rules. Handlers call these; they hold the checks that are about money and state."""
from fastapi import HTTPException

from . import repo

REFUNDABLE = ("paid", "partially_refunded")


def invoice_view(invoice) -> dict:
    return {"id": invoice.id, "status": invoice.status, "total_cents": invoice.total_cents,
            "refunded_cents": invoice.refunded_cents, "customer": invoice.customer_name}


def refund(invoice, amount_cents: int, actor: str, reason: str = ""):
    """Refund part or all of an invoice. Only money that was actually received can go back."""
    if invoice.status not in REFUNDABLE:
        raise HTTPException(status_code=409, detail="invoice is not refundable")
    remaining = invoice.paid_cents - invoice.refunded_cents
    if amount_cents > remaining:
        raise HTTPException(status_code=422, detail="refund exceeds the amount paid")
    refund = repo.create_refund(invoice.id, amount_cents, actor=actor, reason=reason)
    repo.add_refunded(invoice.id, amount_cents)
    repo.set_invoice_status(invoice.id, "refunded" if amount_cents == remaining else "partially_refunded")
    return refund
