"""View dell'applicazione: area socio, area trainer, area admin."""
from datetime import datetime, timedelta
from decimal import Decimal, InvalidOperation

from flask import Blueprint, abort, flash, redirect, render_template, request, url_for
from sqlalchemy import func

from security import is_safe_redirect_url

from .extensions import db
from .models import (
    Booking,
    Exercise,
    Plan,
    PlanItem,
    Slot,
    User,
    WorkoutLog,
    WorkoutLogItem,
)
from .policy import current_subject, evaluate, login_required, now_local, requires

main = Blueprint("main", __name__)
trainer = Blueprint("trainer", __name__, url_prefix="/trainer")
admin = Blueprint("admin", __name__, url_prefix="/admin")


def _active_plan(user_id):
    return Plan.query.filter_by(user_id=user_id, active=True).order_by(Plan.id.desc()).first()


def _int(name, default=None, lo=None, hi=None):
    val = request.form.get(name, type=int)
    if val is None:
        val = default
    if val is None or (lo is not None and val < lo) or (hi is not None and val > hi):
        abort(400, description=f"Valore non valido: {name}")
    return val


def _has_history(s):
    return s.can("booking:create")   # lo storico spetta a chi si allena


@main.app_context_processor
def _inject_history():
    s = current_subject()
    return {"has_history": bool(s and _has_history(s))}

# ---------------------------------------------------------------- area socio
@main.get("/")
def index():
    from .policy import current_subject as cs

    if cs():
        return redirect(url_for("main.dashboard"))
    return render_template("index.html")


@main.get("/login-redirect")
def login_redirect():
    """Rotta di test del controller: redirect solo verso URL sicuri."""
    next_url = request.args.get("next", url_for("main.dashboard"))
    if not is_safe_redirect_url(next_url):
        abort(400, description="URL di redirect non valido")
    return redirect(next_url, code=302)


@main.get("/dashboard")
@login_required
def dashboard():
    s = current_subject()
    upcoming = (
        Booking.query.join(Slot)
        .filter(Booking.user_id == s.id, Booking.status == "confirmed", Slot.starts_at >= now_local())
        .order_by(Slot.starts_at)
        .limit(5)
        .all()
    )
    logs = WorkoutLog.query.filter_by(user_id=s.id).order_by(WorkoutLog.performed_at.desc()).limit(5).all()
    return render_template("dashboard.html", s=s, upcoming=upcoming, plan=_active_plan(s.id), logs=logs)


@main.get("/plan")
@login_required
def plan():
    s = current_subject()
    if not evaluate("plan:read", s, s.user):
        abort(403)
    return render_template("plan.html", s=s, plan=_active_plan(s.id), owner=s.user)


@main.get("/bookings")
@login_required
def bookings():
    s = current_subject()
    start = now_local()
    slots = (
        Slot.query.filter(Slot.starts_at >= start, Slot.starts_at < start + timedelta(days=7))
        .order_by(Slot.starts_at)
        .all()
    )
    taken = dict(
        db.session.query(Booking.slot_id, func.count(Booking.id))
        .filter(Booking.status == "confirmed")
        .group_by(Booking.slot_id)
        .all()
    )
    mine = {
        b.slot_id: b
        for b in Booking.query.filter_by(user_id=s.id, status="confirmed").all()
    }
    return render_template("bookings.html", s=s, slots=slots, taken=taken, mine=mine)


@main.post("/bookings")
@login_required
def book():
    s = current_subject()
    slot_id = _int("slot_id")
    slot = db.session.query(Slot).filter_by(id=slot_id).with_for_update().one_or_none()
    if slot is None:
        abort(404)
    decision = evaluate("booking:create", s, slot)
    if not decision:
        flash(decision.reason, "error")
    else:
        existing = Booking.query.filter_by(user_id=s.id, slot_id=slot.id).first()
        if existing:
            existing.status = "confirmed"
        else:
            db.session.add(Booking(user_id=s.id, slot_id=slot.id))
        db.session.commit()
        flash("Prenotazione confermata", "ok")
    return redirect(url_for("main.bookings"))


@main.post("/bookings/<int:booking_id>/cancel")
@login_required
def cancel(booking_id):
    s = current_subject()
    booking = db.session.get(Booking, booking_id) or abort(404)
    decision = evaluate("booking:cancel", s, booking)
    if not decision:
        flash(decision.reason, "error")
    else:
        booking.status = "cancelled"
        db.session.commit()
        flash("Prenotazione annullata", "ok")
    return redirect(url_for("main.bookings"))


@main.get("/history")
@login_required
def history():
    s = current_subject()
    if not _has_history(s):
        abort(403)
    logs = WorkoutLog.query.filter_by(user_id=s.id).order_by(WorkoutLog.performed_at.desc()).limit(50).all()
    return render_template("history.html", s=s, logs=logs, plan=_active_plan(s.id))


@main.post("/history")
@login_required
def log_workout():
    s = current_subject()
    if not _has_history(s):
        abort(403)
    plan_obj = _active_plan(s.id)
    if plan_obj is None:
        flash("Nessuna scheda attiva da registrare", "error")
        return redirect(url_for("main.history"))
    log = WorkoutLog(user_id=s.id, plan_id=plan_obj.id, notes=(request.form.get("notes") or "")[:500])
    for item in plan_obj.items:
        log.items.append(
            WorkoutLogItem(exercise_id=item.exercise_id, sets=item.sets, reps=item.reps, weight_kg=item.weight_kg)
        )
    db.session.add(log)
    db.session.commit()
    flash("Allenamento registrato", "ok")
    return redirect(url_for("main.history"))


# --------------------------------------------------------------- area trainer
def _item_from_form(plan_id):
    exercise = db.session.get(Exercise, _int("exercise_id")) or abort(400, description="Esercizio obbligatorio")
    try:
        weight = Decimal(request.form.get("weight_kg") or "0")
    except InvalidOperation:
        abort(400, description="Peso non valido")
    if not (Decimal("0") <= weight <= Decimal("500")):
        abort(400, description="Peso non valido")
    return PlanItem(
        plan_id=plan_id,
        exercise_id=exercise.id,
        day_label=(request.form.get("day_label") or "A").strip()[:20],
        sets=_int("sets", 3, 1, 20),
        reps=_int("reps", 10, 1, 100),
        weight_kg=weight,
    )


@trainer.get("/members")
@requires("members:list")
def members():
    s = current_subject()
    q = User.query.filter(User.id != s.id)
    if not s.can("plan:read-any"):  # chi non vede tutte le schede vede solo i propri assegnati
        q = q.filter(User.trainer_id == s.id)
    return render_template("trainer_members.html", s=s, members=q.order_by(User.username).all())


@trainer.route("/members/<int:uid>/plan", methods=["GET", "POST"])
@requires("members:list")
def member_plan(uid):
    s = current_subject()
    owner = db.session.get(User, uid) or abort(404)
    if not evaluate("plan:read", s, owner):
        abort(403)

    if request.method == "POST":
        if not evaluate("plan:write", s, owner):
            abort(403)
        action = request.form.get("action")
        if action == "new_plan":
            name = (request.form.get("name") or "").strip()[:100]
            if not name:
                abort(400, description="Nome scheda obbligatorio")
            if not request.form.get("exercise_id"):
                abort(400, description="La scheda deve avere almeno un esercizio")
            new = Plan(user_id=owner.id, trainer_id=s.id, name=name)
            item = None
            db.session.add(new)
            db.session.flush()                      # ottiene new.id
            item = _item_from_form(new.id)          # valida prima di toccare la scheda attiva
            Plan.query.filter(
                Plan.user_id == owner.id, Plan.active.is_(True), Plan.id != new.id
            ).update({"active": False})
            db.session.add(item)
        elif action == "add_item":
            plan_obj = _active_plan(owner.id) or abort(400, description="Crea prima una scheda")
            db.session.add(_item_from_form(plan_obj.id))
        else:
            abort(400)
        db.session.commit()
        return redirect(url_for("trainer.member_plan", uid=owner.id))

    return render_template(
        "trainer_plan.html",
        s=s,
        owner=owner,
        plan=_active_plan(owner.id),
        exercises=Exercise.query.order_by(Exercise.muscle_group, Exercise.name).all(),
    )

# ----------------------------------------------------------------- area admin
@admin.route("/slots", methods=["GET", "POST"])
@requires("slots:manage")
def slots():
    if request.method == "POST":
        try:
            starts = datetime.strptime(request.form.get("starts_at", ""), "%Y-%m-%dT%H:%M")
        except ValueError:
            abort(400, description="Data/ora non valida")
        minutes = _int("minutes", 60, 15, 240)
        capacity = _int("capacity", 10, 1, 100)
        db.session.add(Slot(starts_at=starts, ends_at=starts + timedelta(minutes=minutes), capacity=capacity))
        db.session.commit()
        flash("Fascia creata", "ok")
        return redirect(url_for("admin.slots"))
    upcoming = Slot.query.filter(Slot.starts_at >= now_local()).order_by(Slot.starts_at).limit(100).all()
    taken = dict(
        db.session.query(Booking.slot_id, func.count(Booking.id))
        .filter(Booking.status == "confirmed")
        .group_by(Booking.slot_id)
        .all()
    )
    return render_template("admin_slots.html", s=current_subject(), slots=upcoming, taken=taken)


@admin.route("/members", methods=["GET", "POST"])
@requires("members:manage")
def manage_members():
    s = current_subject()
    if request.method == "POST":
        user = db.session.get(User, _int("user_id")) or abort(404)

        # Scadenza abbonamento: solo per chi non è esentato da Keycloak (non per il personale)
        raw_exp = (request.form.get("membership_expiry") or "").strip()
        new_expiry = None
        if raw_exp and not user.membership_exempt:
            try:
                new_expiry = datetime.strptime(raw_exp, "%Y-%m-%d").date()
            except ValueError:
                abort(400, description="Data non valida")

        # Trainer: la tendina non esiste per i trainer, quindi il campo puo' mancare.
        # Se c'e', la regola è valutata SEMPRE nel backend (anche per POST costruiti a mano).
        assign = "trainer_id" in request.form
        chosen = None
        if assign:
            raw_trainer = (request.form.get("trainer_id") or "").strip()
            if raw_trainer:
                if not raw_trainer.isdigit():
                    abort(400, description="Trainer non valido")
                chosen = db.session.get(User, int(raw_trainer)) or abort(400, description="Trainer inesistente")
            decision = evaluate("members:assign-trainer", s, (user, chosen))
            if not decision:
                abort(403, description=decision.reason)

        if new_expiry is not None:
            user.membership_expiry = new_expiry
        if assign:
            user.trainer_id = chosen.id if chosen else None
        db.session.commit()
        flash("Socio aggiornato", "ok")
        return redirect(url_for("admin.manage_members"))

    users = User.query.order_by(User.username).all()
    trainers = [u for u in users if u.can_train]  # solo chi Keycloak indica come assegnabile
    return render_template("admin_members.html", s=s, users=users, trainers=trainers)
