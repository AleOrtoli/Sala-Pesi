from datetime import datetime

from sqlalchemy import false

from .extensions import db


class User(db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    sub = db.Column(db.String(64), unique=True, nullable=False)  # subject Keycloak
    username = db.Column(db.String(80), nullable=False)
    email = db.Column(db.String(254))
    full_name = db.Column(db.String(120))
    membership_expiry = db.Column(db.Date)  # attributo usato dalle policy ABAC
    trainer_id = db.Column(db.Integer, db.ForeignKey("users.id"))
    last_login = db.Column(db.DateTime)
    # Istantanea dei permessi Keycloak dell'utente all'ultimo login (attributi per le
    # regole sui dati: servono perche' l'admin decide su ALTRI utenti, di cui in sessione
    # non ha i permessi). Default False = fail-closed finche' l'utente non fa login.
    can_train = db.Column(db.Boolean, nullable=False, default=False, server_default=false())
    membership_exempt = db.Column(db.Boolean, nullable=False, default=False, server_default=false())

    trainer = db.relationship("User", remote_side=[id])

    @property
    def display_name(self):
        return self.full_name or self.username


class Exercise(db.Model):
    __tablename__ = "exercises"

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), unique=True, nullable=False)
    muscle_group = db.Column(db.String(50), nullable=False)


class Slot(db.Model):
    """Fascia oraria prenotabile della sala pesi."""

    __tablename__ = "slots"

    id = db.Column(db.Integer, primary_key=True)
    starts_at = db.Column(db.DateTime, nullable=False, index=True)  # ora locale
    ends_at = db.Column(db.DateTime, nullable=False)
    capacity = db.Column(db.Integer, nullable=False, default=10)

    __table_args__ = (db.CheckConstraint("capacity > 0", name="ck_slot_capacity"),)


class Booking(db.Model):
    __tablename__ = "bookings"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    slot_id = db.Column(db.Integer, db.ForeignKey("slots.id"), nullable=False)
    status = db.Column(db.String(12), nullable=False, default="confirmed")  # confirmed|cancelled
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    user = db.relationship("User")
    slot = db.relationship("Slot")

    __table_args__ = (db.UniqueConstraint("user_id", "slot_id", name="uq_booking_user_slot"),)


class Plan(db.Model):
    """Scheda di allenamento assegnata a un socio da un trainer."""

    __tablename__ = "plans"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    trainer_id = db.Column(db.Integer, db.ForeignKey("users.id"))
    name = db.Column(db.String(100), nullable=False)
    active = db.Column(db.Boolean, nullable=False, default=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    items = db.relationship(
        "PlanItem", cascade="all, delete-orphan", order_by="PlanItem.day_label, PlanItem.id"
    )


class PlanItem(db.Model):
    __tablename__ = "plan_items"

    id = db.Column(db.Integer, primary_key=True)
    plan_id = db.Column(db.Integer, db.ForeignKey("plans.id"), nullable=False)
    exercise_id = db.Column(db.Integer, db.ForeignKey("exercises.id"), nullable=False)
    day_label = db.Column(db.String(20), nullable=False, default="A")
    sets = db.Column(db.Integer, nullable=False, default=3)
    reps = db.Column(db.Integer, nullable=False, default=10)
    weight_kg = db.Column(db.Numeric(5, 1))

    exercise = db.relationship("Exercise")


class WorkoutLog(db.Model):
    __tablename__ = "workout_logs"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    plan_id = db.Column(db.Integer, db.ForeignKey("plans.id"))
    performed_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    notes = db.Column(db.String(500))

    plan = db.relationship("Plan")
    items = db.relationship("WorkoutLogItem", cascade="all, delete-orphan")


class WorkoutLogItem(db.Model):
    __tablename__ = "workout_log_items"

    id = db.Column(db.Integer, primary_key=True)
    log_id = db.Column(db.Integer, db.ForeignKey("workout_logs.id"), nullable=False)
    exercise_id = db.Column(db.Integer, db.ForeignKey("exercises.id"), nullable=False)
    sets = db.Column(db.Integer, nullable=False)
    reps = db.Column(db.Integer, nullable=False)
    weight_kg = db.Column(db.Numeric(5, 1))

    exercise = db.relationship("Exercise")
