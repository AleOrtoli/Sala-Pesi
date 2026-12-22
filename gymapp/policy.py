"""Autorizzazione: Keycloak decide i permessi (RBAC), OPA decide sugli attributi (ABAC),
questo modulo applica le decisioni (PEP) e raccoglie i dati per OPA (PIP).

Modello (XACML semplificato):
  PDP 1  Keycloak Authorization Services: risorse, scope, policy per ruolo e permessi.
         Al login l'app chiede l'elenco dei permessi dell'utente e lo salva in sessione
         come "risorsa#scope" (vedi auth.callback).
  PDP 2  OPA (Open Policy Agent): le regole sugli ATTRIBUTI (scadenza abbonamento, proprietario
         della scheda, trainer assegnato, capienza, orari...) sono nei file policy/*.rego,
         NON in questo codice. Per cambiarle si modificano i .rego, non l'app.
  PEP    questo modulo: nega l'azione se manca il permesso Keycloak o se OPA risponde no.
  PIP    il database dell'app: qui si leggono SOLO i dati (nessuna regola) e si mandano a OPA.

Nel codice non compare nessun nome di ruolo e nessuna regola sugli attributi.
Deny-by-default: un'azione sconosciuta, un permesso mancante, OPA irraggiungibile, lento,
con risposta anomala o con certificato client non valido sono sempre una NEGAZIONE.
"""
import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from functools import wraps
from zoneinfo import ZoneInfo

import requests
from flask import abort, current_app, g, redirect, request, session, url_for
from sqlalchemy import func

from security import is_safe_redirect_url

from .extensions import db
from .models import Booking, Slot, User

log = logging.getLogger(__name__)

# Ruoli mostrati in interfaccia (solo estetica: NON servono per autorizzare)
DISPLAY_ROLES = frozenset({"member", "trainer", "admin"})

# Azione dell'app -> (risorsa, scope) definiti in Keycloak.
ACTIONS = {
    "booking:create": ("booking", "create"),
    "booking:cancel": ("booking", "cancel"),
    "booking:cancel-any": ("booking", "cancel-any"),
    "plan:read": ("plan", "read"),
    "plan:read-assigned": ("plan", "read-assigned"),
    "plan:read-any": ("plan", "read-any"),
    "plan:write-assigned": ("plan", "write-assigned"),
    "plan:write-any": ("plan", "write-any"),
    "plan:write-own": ("plan", "write-own"),
    "members:list": ("members", "list"),
    "members:manage": ("members", "manage"),
    "slots:manage": ("slots", "manage"),
    # Attributi del personale decisi da Keycloak (non da nomi di ruolo nel codice):
    "staff:assignable": ("staff", "assignable"),          # puo' essere assegnato come trainer
    "staff:membership-exempt": ("staff", "membership-exempt"),  # nessuna scadenza abbonamento
    # Assegnare un trainer a un utente richiede il permesso di gestione soci
    "members:assign-trainer": ("members", "manage"),
}


def permission_key(resource: str, scope: str) -> str:
    return f"{resource}#{scope}"


def permissions_from_response(data) -> set:
    """Converte la risposta di Keycloak (response_mode=permissions) in {"risorsa#scope"}."""
    perms = set()
    if not isinstance(data, list):
        return perms
    for item in data:
        if not isinstance(item, dict):
            continue
        name = item.get("rsname")
        if not isinstance(name, str):
            continue
        for scope in item.get("scopes") or []:
            if isinstance(scope, str):
                perms.add(permission_key(name, scope))
    return perms


def has_permission(perms, action: str) -> bool:
    """True se l'insieme di permessi "risorsa#scope" contiene quello dell'azione."""
    target = ACTIONS.get(action)
    return bool(target) and permission_key(*target) in perms


def now_local() -> datetime:
    """Ora locale naive (gli slot sono salvati in ora locale)."""
    return datetime.now(ZoneInfo("Europe/Rome")).replace(tzinfo=None)


@dataclass
class Decision:
    allowed: bool
    reason: str = ""

    def __bool__(self):
        return self.allowed


ALLOW = Decision(True)


def deny(reason: str) -> Decision:
    return Decision(False, reason)


@dataclass
class Subject:
    user: User
    roles: frozenset = field(default_factory=frozenset)   # solo per la visualizzazione
    perms: frozenset = field(default_factory=frozenset)   # permessi concessi da Keycloak

    @property
    def id(self):
        return self.user.id

    def can(self, action: str) -> bool:
        """True se Keycloak ha concesso il permesso corrispondente all'azione."""
        return has_permission(self.perms, action)

    @property
    def membership_required(self) -> bool:
        """L'abbonamento si controlla solo se Keycloak non esenta l'utente (personale)."""
        return not self.can("staff:membership-exempt")


def current_subject():
    if "subject" in g:
        return g.subject
    uid = session.get("uid")
    user = db.session.get(User, uid) if uid else None
    if user is None:
        g.subject = None
    else:
        g.subject = Subject(
            user=user,
            roles=frozenset(session.get("roles", [])) & DISPLAY_ROLES,
            perms=frozenset(session.get("perms", [])),
        )
    return g.subject


# --------------------------------------------------------------------------
# PIP: raccolta dei dati per OPA (nessuna regola qui: solo lettura di attributi)
# --------------------------------------------------------------------------
# Azioni la cui decisione spetta a OPA (regole in policy/gym_abac.rego)
OPA_ACTIONS = frozenset({
    "plan:read", "plan:write", "booking:create", "booking:cancel", "members:assign-trainer",
})
OPA_DECISION_PATH = "/v1/data/gym/abac/decision"


def _epoch(dt: datetime) -> float:
    """Secondi di un'ora locale naive: i confronti tra orari locali restano coerenti."""
    return dt.replace(tzinfo=timezone.utc).timestamp()


def _user_attrs(u: User) -> dict:
    return {"id": u.id, "can_train": bool(u.can_train)}


def _resource_attributes(action: str, subject: "Subject", resource) -> dict:
    if action == "plan:read" or action == "plan:write":
        return {"owner_id": resource.id, "owner_trainer_id": resource.trainer_id}
    if action == "booking:create":
        slot = resource
        taken = (
            db.session.query(func.count(Booking.id))
            .filter(Booking.slot_id == slot.id, Booking.status == "confirmed")
            .scalar()
        )
        already = Booking.query.filter_by(user_id=subject.id, slot_id=slot.id, status="confirmed").first()
        day_start = datetime.combine(slot.starts_at.date(), datetime.min.time())
        day_end = day_start.replace(hour=23, minute=59, second=59, microsecond=999999)
        per_day = (
            db.session.query(func.count(Booking.id))
            .join(Slot, Booking.slot_id == Slot.id)
            .filter(
                Booking.user_id == subject.id,
                Booking.status == "confirmed",
                Slot.starts_at >= day_start,
                Slot.starts_at <= day_end,
            )
            .scalar()
        )
        expiry = subject.user.membership_expiry
        return {
            "slot": {
                "date": slot.starts_at.date().isoformat(),
                "starts_at": _epoch(slot.starts_at),
                "capacity": slot.capacity,
                "taken": int(taken or 0),
            },
            "user": {"membership_expiry": expiry.isoformat() if expiry else None},
            "already_booked": already is not None,
            "bookings_that_day": int(per_day or 0),
        }
    if action == "booking:cancel":
        return {
            "user_id": resource.user_id,
            "status": resource.status,
            "starts_at": _epoch(resource.slot.starts_at),
        }
    if action == "members:assign-trainer":
        target, chosen = resource
        return {"target": _user_attrs(target), "chosen": _user_attrs(chosen) if chosen else None}
    raise ValueError(action)


def build_opa_input(action: str, subject: "Subject", resource) -> dict:
    return {
        "action": action,
        "now": _epoch(now_local()),
        "subject": {"id": subject.id, "perms": sorted(subject.perms)},
        "resource": _resource_attributes(action, subject, resource),
    }


# --------------------------------------------------------------------------
# PDP 2: chiamata a OPA (fail-closed su qualunque anomalia)
# --------------------------------------------------------------------------
def opa_decide(payload: dict) -> Decision:
    cfg = current_app.config
    try:
        resp = requests.post(
            cfg["OPA_URL"] + OPA_DECISION_PATH,
            json={"input": payload},
            cert=(cfg["OPA_CLIENT_CERT"], cfg["OPA_CLIENT_KEY"]),   # mTLS: identita' di Flask verso OPA
            timeout=cfg.get("OPA_TIMEOUT", 3),
            verify=cfg.get("OPA_CA_BUNDLE") or True,
        )
    except requests.RequestException as exc:
        log.error("OPA non raggiungibile: %s", exc.__class__.__name__)
        return deny("Servizio di policy non disponibile")
    if resp.status_code != 200:
        log.error("OPA ha risposto HTTP %s", resp.status_code)
        return deny("Servizio di policy non disponibile")
    try:
        result = resp.json().get("result")
    except (ValueError, AttributeError):
        log.error("risposta OPA non valida")
        return deny("Servizio di policy non disponibile")
    if not isinstance(result, dict):
        return deny("Operazione non consentita")  # nessuna decisione (es. policy non caricate)
    if result.get("allow") is True:
        return ALLOW
    reason = result.get("reason")
    return deny(reason if isinstance(reason, str) and reason else "Operazione non consentita")


def evaluate(action: str, subject: Subject, resource=None) -> Decision:
    if action in OPA_ACTIONS:
        try:
            payload = build_opa_input(action, subject, resource)
        except Exception:  # dati mancanti o inattesi: mai concedere
            log.exception("input OPA non costruibile per %s", action)
            return deny("Operazione non consentita")
        return opa_decide(payload)
    return ALLOW if subject.can(action) else deny("Permesso negato")


# --------------------------------------------------------------------------
# Decorator
# --------------------------------------------------------------------------
def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if current_subject() is None:
            target = request.script_root + request.full_path.rstrip("?")
            nxt = target if is_safe_redirect_url(target) else None
            return redirect(url_for("auth.login", next=nxt))
        return view(*args, **kwargs)

    return wrapped


def requires(action: str):
    """Azioni senza risorsa: basta il permesso Keycloak. Le altre usano evaluate() nella view."""

    def decorator(view):
        @wraps(view)
        @login_required
        def wrapped(*args, **kwargs):
            if not evaluate(action, current_subject()):
                abort(403)
            return view(*args, **kwargs)

        return wrapped

    return decorator