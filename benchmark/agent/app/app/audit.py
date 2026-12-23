import logging

log = logging.getLogger("desk.audit")


def audit_log(actor: str, action: str, target: str):
    log.info("audit actor=%s action=%s target=%s", actor, action, target)
