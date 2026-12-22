# Policy ABAC della Sala Pesi (OPA - Open Policy Agent).
#
# Qui stanno le regole sugli ATTRIBUTI. Il codice Flask non le contiene: raccoglie i dati
# (proprietario della scheda, scadenza, capienza, orario...) dal database e li manda a OPA;
# OPA risponde {"allow": true|false, "reason": "..."}.
#
# I permessi "risorsa#scope" li concede Keycloak (RBAC): arrivano qui nell'elenco
# input.subject.perms, gia' valutati. Le soglie (prenotazioni al giorno, ore minime per
# annullare) sono in policy/data.json.
#
# Fail-closed: allow e' false se non si dimostra il contrario; qualunque attributo mancante
# o di tipo inatteso fa fallire le condizioni e la richiesta e' negata.
#
# Input:
#   {"action": "booking:create", "now": <secondi>, "subject": {"id": 1, "perms": ["booking#create"]},
#    "resource": {...}}      (la forma di "resource" dipende dall'azione, vedi sotto)
package gym.abac

import rego.v1

default allow := false

# --- permessi concessi da Keycloak ---------------------------------------------------
perms := {p | some p in input.subject.perms}

has(p) if {
	p in perms
}

# Il personale esentato da Keycloak non ha scadenza dell'abbonamento
exempt if {
	has("staff#membership-exempt")
}

# --- plan:read  (resource: owner_id, owner_trainer_id) ---------------------------------
allow if {
	input.action == "plan:read"
	plan_read_ok
}

plan_read_ok if {
	input.resource.owner_id == input.subject.id
	has("plan#read")
}

plan_read_ok if {
	input.resource.owner_id != input.subject.id
	has("plan#read-any")
}

plan_read_ok if {
	input.resource.owner_id != input.subject.id
	has("plan#read-assigned")
	input.resource.owner_trainer_id == input.subject.id
}

# --- plan:write  (resource: owner_id, owner_trainer_id) ------------------------------
allow if {
	input.action == "plan:write"
	plan_write_ok
}

plan_write_ok if {
	has("plan#write-any")
}

plan_write_ok if {
	has("plan#write-assigned")
	input.resource.owner_trainer_id == input.subject.id
}

# il personale con plan#write-own scrive solo la propria scheda
plan_write_ok if {
	has("plan#write-own")
	input.resource.owner_id == input.subject.id
}

# --- booking:create ---------------------------------------------------------------------
# resource: slot {date, starts_at, capacity, taken}, user {membership_expiry},
#           already_booked, bookings_that_day
allow if {
	input.action == "booking:create"
	booking_create_ok
}

booking_create_ok if {
	has("booking#create")
	membership_ok
	input.resource.slot.starts_at > input.now
	input.resource.slot.taken < input.resource.slot.capacity
	staff_slot_ok
	input.resource.already_booked == false
	input.resource.bookings_that_day < data.gym_config.max_bookings_per_day
}

# il personale prenota solo se i posti liberi sono più di staff_min_free_seats
staff_slot_ok if {
	not exempt
}

staff_slot_ok if {
	exempt
	input.resource.slot.capacity - input.resource.slot.taken > data.gym_config.staff_min_free_seats
}

membership_ok if {
	exempt
}

membership_ok if {
	not exempt
	is_string(input.resource.user.membership_expiry)
	input.resource.user.membership_expiry >= input.resource.slot.date
}

# --- booking:cancel  (resource: user_id, status, starts_at) ------------------------------
allow if {
	input.action == "booking:cancel"
	booking_cancel_ok
}

booking_cancel_ok if {
	input.resource.user_id == input.subject.id
	has("booking#cancel")
	cancel_timing_ok
}

booking_cancel_ok if {
	input.resource.user_id != input.subject.id
	has("booking#cancel-any")
	cancel_timing_ok
}

cancel_timing_ok if {
	input.resource.status == "confirmed"
	input.resource.starts_at - input.now >= data.gym_config.cancel_min_hours * 3600
}

# --- members:assign-trainer  (resource: target {id, can_train}, chosen null | {id, can_train})
allow if {
	input.action == "members:assign-trainer"
	assign_trainer_ok
}

# togliere il trainer e' sempre consentito a chi gestisce i soci
assign_trainer_ok if {
	has("members#manage")
	input.resource.chosen == null
}

assign_trainer_ok if {
	has("members#manage")
	input.resource.chosen.id != input.resource.target.id
	input.resource.target.can_train == false
	input.resource.chosen.can_train == true
}

# --- risposta ---------------------------------------------------------------------------
decision := {"allow": true, "reason": ""} if {
	allow
}

decision := {"allow": false, "reason": reason} if {
	not allow
}

# Motivo mostrato all'utente (solo informativo: l'esito e' deciso da "allow").
# Le clausole seguono l'ordine dei controlli; l'ultima e' il caso generico.
reason := "Permesso negato" if {
	input.action == "plan:read"
	input.resource.owner_id == input.subject.id
} else := "Non puoi vedere la scheda di questo socio" if {
	input.action == "plan:read"
} else := "Puoi modificare solo la tua scheda o quella dei tuoi assistiti" if {
	input.action == "plan:write"
} else := "Non hai il permesso di prenotare" if {
	input.action == "booking:create"
	not has("booking#create")
} else := "Abbonamento assente o scaduto per la data scelta" if {
	input.action == "booking:create"
	not membership_ok
} else := "La fascia oraria e' gia' iniziata" if {
	input.action == "booking:create"
	not input.resource.slot.starts_at > input.now
} else := "Fascia oraria al completo" if {
	input.action == "booking:create"
	not input.resource.slot.taken < input.resource.slot.capacity
} else := "Hai gia' prenotato questa fascia" if {
	input.action == "booking:create"
	not input.resource.already_booked == false
} else := sprintf("Il personale puo' prenotare solo con piu' di %d posti liberi", [data.gym_config.staff_min_free_seats]) if {
	input.action == "booking:create"
	not staff_slot_ok
} else := "Hai raggiunto il limite di prenotazioni giornaliere" if {
	input.action == "booking:create"
} else := "Non hai il permesso di annullare prenotazioni" if {
	input.action == "booking:cancel"
	input.resource.user_id == input.subject.id
	not has("booking#cancel")
} else := "Puoi annullare solo le tue prenotazioni" if {
	input.action == "booking:cancel"
	input.resource.user_id != input.subject.id
	not has("booking#cancel-any")
} else := "Prenotazione gia' annullata" if {
	input.action == "booking:cancel"
	input.resource.status != "confirmed"
} else := sprintf("Annullamento possibile fino a %d ore prima", [data.gym_config.cancel_min_hours]) if {
	input.action == "booking:cancel"
} else := "Permesso negato" if {
	input.action == "members:assign-trainer"
	not has("members#manage")
} else := "Un utente non puo' essere trainer di se stesso" if {
	input.action == "members:assign-trainer"
	input.resource.chosen.id == input.resource.target.id
} else := "Un trainer non puo' avere un trainer assegnato" if {
	input.action == "members:assign-trainer"
	input.resource.target.can_train == true
} else := "L'utente scelto non puo' essere assegnato come trainer" if {
	input.action == "members:assign-trainer"
} else := "Operazione non consentita"
