# Test delle policy ABAC.  Esecuzione (dalla cartella del progetto):
#   ./scripts/07_test_policy.sh
# oppure:  docker run --rm -v "$PWD/policy:/policy:ro" openpolicyagent/opa:1.0.0 test /policy -v
package gym.abac_test

import data.gym.abac
import rego.v1

cfg := {"max_bookings_per_day": 2, "cancel_min_hours": 2}

member := {"id": 1, "perms": ["booking#create", "booking#cancel", "plan#read"]}

trainer := {"id": 2, "perms": [
	"booking#create", "booking#cancel", "plan#read", "plan#read-assigned", "plan#write-assigned",
	"members#list", "staff#assignable", "staff#membership-exempt",
]}

admin := {"id": 3, "perms": [
	"booking#cancel-any", "plan#read", "plan#read-any", "plan#write-any",
	"members#list", "members#manage", "slots#manage", "staff#membership-exempt",
]}

slot_ok := {"date": "2026-12-10", "starts_at": 2000000, "capacity": 10, "taken": 3}

book(subject, expiry, slot, already, per_day) := {
	"action": "booking:create", "now": 1000000, "subject": subject,
	"resource": {"slot": slot, "user": {"membership_expiry": expiry}, "already_booked": already, "bookings_that_day": per_day},
}

cancel(subject, owner, status, starts_at) := {
	"action": "booking:cancel", "now": 1000000, "subject": subject,
	"resource": {"user_id": owner, "status": status, "starts_at": starts_at},
}

assign_req(subject, target, chosen) := {
	"action": "members:assign-trainer", "now": 1000000, "subject": subject,
	"resource": {"target": target, "chosen": chosen},
}

# --- prenotazione ---
test_member_valid_membership_can_book if {
	abac.decision.allow with input as book(member, "2026-12-31", slot_ok, false, 0) with data.gym_config as cfg
}

test_member_expired_cannot_book if {
	d := abac.decision with input as book(member, "2026-12-01", slot_ok, false, 0) with data.gym_config as cfg
	not d.allow
	d.reason == "Abbonamento assente o scaduto per la data scelta"
}

test_member_without_expiry_cannot_book if {
	not abac.decision.allow with input as book(member, null, slot_ok, false, 0) with data.gym_config as cfg
}

test_trainer_exempt_can_book_without_expiry if {
	abac.decision.allow with input as book(trainer, null, slot_ok, false, 0) with data.gym_config as cfg
}

test_exempt_still_blocked_when_full if {
	full := object.union(slot_ok, {"taken": 10})
	not abac.decision.allow with input as book(trainer, null, full, false, 0) with data.gym_config as cfg
}

test_cannot_book_started_slot if {
	past := object.union(slot_ok, {"starts_at": 900000})
	not abac.decision.allow with input as book(member, "2026-12-31", past, false, 0) with data.gym_config as cfg
}

test_cannot_book_twice if {
	not abac.decision.allow with input as book(member, "2026-12-31", slot_ok, true, 0) with data.gym_config as cfg
}

test_daily_limit if {
	not abac.decision.allow with input as book(member, "2026-12-31", slot_ok, false, 2) with data.gym_config as cfg
	abac.decision.allow with input as book(member, "2026-12-31", slot_ok, false, 1) with data.gym_config as cfg
}

test_admin_has_no_booking_permission if {
	not abac.decision.allow with input as book(admin, null, slot_ok, false, 0) with data.gym_config as cfg
}

# --- annullamento ---
test_cancel_own_far_enough if {
	abac.decision.allow with input as cancel(member, 1, "confirmed", 1000000 + 3 * 3600) with data.gym_config as cfg
}

test_cancel_too_late if {
	d := abac.decision with input as cancel(member, 1, "confirmed", 1000000 + 3600) with data.gym_config as cfg
	not d.allow
	d.reason == "Annullamento possibile fino a 2 ore prima"
}

test_cancel_other_user_needs_cancel_any if {
	not abac.decision.allow with input as cancel(member, 9, "confirmed", 1000000 + 5 * 3600) with data.gym_config as cfg
	abac.decision.allow with input as cancel(admin, 9, "confirmed", 1000000 + 5 * 3600) with data.gym_config as cfg
}

test_cancel_already_cancelled if {
	not abac.decision.allow with input as cancel(member, 1, "cancelled", 1000000 + 5 * 3600) with data.gym_config as cfg
}

# --- schede ---
read_plan(subject, owner, owner_trainer) := {
	"action": "plan:read", "now": 1000000, "subject": subject,
	"resource": {"owner_id": owner, "owner_trainer_id": owner_trainer},
}

test_read_own_plan if {
	abac.decision.allow with input as read_plan(member, 1, null)
}

test_member_cannot_read_other_plan if {
	not abac.decision.allow with input as read_plan(member, 9, 2)
}

test_trainer_reads_assigned_only if {
	abac.decision.allow with input as read_plan(trainer, 9, 2)
	not abac.decision.allow with input as read_plan(trainer, 9, 77)
	not abac.decision.allow with input as read_plan(trainer, 9, null)
}

test_admin_reads_any_plan if {
	abac.decision.allow with input as read_plan(admin, 9, 2)
}

write_plan(subject, owner_trainer) := {
	"action": "plan:write", "now": 1000000, "subject": subject,
	"resource": {"owner_id": 9, "owner_trainer_id": owner_trainer},
}

test_write_plan_rules if {
	abac.decision.allow with input as write_plan(trainer, 2)
	not abac.decision.allow with input as write_plan(trainer, 77)
	abac.decision.allow with input as write_plan(admin, 77)
	not abac.decision.allow with input as write_plan(member, 1)
}

# --- assegnazione trainer ---
user_member := {"id": 10, "can_train": false}

user_trainer := {"id": 2, "can_train": true}

user_admin := {"id": 3, "can_train": false}

test_admin_assigns_trainer if {
	abac.decision.allow with input as assign_req(admin, user_member, user_trainer)
}

test_admin_cannot_be_chosen_as_trainer if {
	d := abac.decision with input as assign_req(admin, user_member, user_admin)
	not d.allow
	d.reason == "L'utente scelto non puo' essere assegnato come trainer"
}

test_trainer_cannot_assign if {
	not abac.decision.allow with input as assign_req(trainer, user_member, user_trainer)
}

test_trainer_cannot_have_a_trainer if {
	not abac.decision.allow with input as assign_req(admin, user_trainer, {"id": 4, "can_train": true})
}

test_not_self_trainer if {
	not abac.decision.allow with input as assign_req(admin, {"id": 2, "can_train": false}, user_trainer)
}

test_remove_trainer_allowed_for_managers if {
	abac.decision.allow with input as assign_req(admin, user_member, null)
	not abac.decision.allow with input as assign_req(member, user_member, null)
}

# --- fail-closed ---
test_unknown_action_denied if {
	not abac.decision.allow with input as {"action": "boh", "subject": admin}
}

test_empty_input_denied if {
	not abac.decision.allow with input as {}
}

test_missing_attributes_denied if {
	not abac.decision.allow with input as {"action": "booking:create", "now": 1, "subject": member, "resource": {}} with data.gym_config as cfg
}

test_missing_config_denied if {
	not abac.decision.allow with input as book(member, "2026-12-31", slot_ok, false, 0) with data.gym_config as {}
}
