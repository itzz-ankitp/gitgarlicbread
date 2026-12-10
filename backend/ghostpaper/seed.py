"""Demonstration-environment seeder (synthetic data only).

Creates exactly the fixed configuration from the problem statement:
  500 centres (100 = 20% offline), 10 topics, 40 setters x 75 = 3,000
  approved questions, 5 trustees, plus admin / reviewers / investigator.
Trustees are enrolled through the real enrolment ceremony
(services/trustees.py); the seeder merely SIMULATES the trustees' devices and
writes the device-generated private keys to data/demo_keys/ so the demo can be
driven from one machine. That is the only reason private keys exist here, and
it is refused unless GP_DEMO_MODE=true. In production each trustee / centre
generates keys on its own device and the server never sees them.
"""
from __future__ import annotations

import json
import os
import random
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from . import audit
from .clients import new_keyfile, trustee_device_enroll
from .config import get_settings
from .models import Centre, KeyMetadata, Question, QuestionReview, Topic, Trustee, User
from .security import hash_password
from .services.bank import add_version, set_difficulty
from .synthetic import PLACES, TOPICS, build_bank

DEMO_PASSWORD = os.environ.get("GP_DEMO_PASSWORD", "ghostpaper-demo")
TRUSTEE_NAMES = ["Justice R. Iyer (retd.)", "Prof. Anjali Menon", "Dr. Farhan Qureshi", "Ms. Leela Fernandes", "Shri K. Venkatesh"]


def _write_key(path: Path, data: dict):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(data, f, indent=1)


class DemoSeedRefused(RuntimeError):
    pass


SYNTHETIC_SE = 0.15  # declared standard error of the synthetic generator's difficulties (logits)


def mark_synthetic(q: Question) -> None:
    q.calibration_status = "SYNTHETIC"
    q.difficulty_se = SYNTHETIC_SE
    q.calibration_method = "synthetic-generator"
    q.calibration_version = "synthetic-v1"
    q.calibration_sample_size = None


def seed_base(db: Session, n_centres: int = 500, offline_every: int = 5, keys_dir: Path | None = None, extra_workflow: bool = True) -> dict:
    if not get_settings().demo_mode:
        raise DemoSeedRefused("refusing to create demo accounts or device private keys: GP_DEMO_MODE is not true")
    keys_dir = keys_dir or (get_settings().data_dir / "demo_keys")
    pw = hash_password(DEMO_PASSWORD)  # one hash reused for speed; demo only
    rng = random.Random(2026)

    def user(username, name, role, **kw):
        u = User(username=username, display_name=name, role=role, password_hash=pw, **kw)
        db.add(u)
        db.flush()
        return u

    admin = user("admin", "Examination Controller", "ADMIN")
    audit.record(db, "SYSTEM_SEEDED", actor=admin, details={"note": "synthetic demonstration environment"})
    reviewers = [user("reviewer1", "Dr. Kavita Rao (Reviewer)", "REVIEWER"), user("reviewer2", "Mr. Joseph Mathew (Reviewer)", "REVIEWER")]
    user("investigator", "Insp. Meera Kulkarni (Investigator)", "INVESTIGATOR")

    topics = []
    for code, name in TOPICS:
        t = Topic(code=code, name=name)
        db.add(t)
        topics.append(t)
    db.flush()

    setters = [user(f"setter{i + 1:02d}", f"Setter S{i + 1:02d}", "SETTER", setter_code=f"S{i + 1:02d}") for i in range(40)]

    from .services.trustees import complete_enrollment, issue_invitation

    trustee_keys = {}
    for slot in range(1, 6):
        u = user(f"trustee{slot}", TRUSTEE_NAMES[slot - 1], "TRUSTEE")
        t = Trustee(user_id=u.id, slot=slot, ed25519_pk="", x25519_pk="", status="PENDING", key_version=0)
        db.add(t)
        db.flush()
        code, inv = issue_invitation(db, admin, t)
        # --- simulated trustee device (demo only): keys are generated "on the device" ---
        kf, req = trustee_device_enroll(code, slot, u.username, inv.key_version)
        complete_enrollment(db, u, req["invitation_code"], req["ed25519_pk"], req["x25519_pk"], req["key_version"], req["message"], req["signature"])
        t.enrollment_method = "DEMO_SIMULATED"
        db.add(KeyMetadata(purpose="trustee_sign", owner=f"trustee{slot}", algorithm="ed25519", public_key=kf["ed25519_pk"], fingerprint=kf["ed25519_pk"][:16]))
        _write_key(keys_dir / "trustees" / f"trustee-{slot}.json", kf)
        trustee_keys[slot] = kf
    db.flush()

    centre_keys = {}
    for i in range(n_centres):
        code = f"C{i + 1:03d}"
        kf = new_keyfile("centre", code)
        place = PLACES[i % len(PLACES)]
        c = Centre(code=code, name=f"{place} Examination Centre {i // len(PLACES) + 1}", region=place, ed25519_pk=kf["ed25519_pk"], x25519_pk=kf["x25519_pk"],
                   connectivity="OFFLINE" if (i + 1) % offline_every == 0 else "ONLINE", sms_number=f"+91-9{rng.randint(100000000, 999999999)}")
        db.add(c)
        db.flush()
        kf["centre_id"] = c.id
        user(f"centre-{code.lower()}", f"Superintendent, {code}", "CENTRE", centre_id=c.id)
        _write_key(keys_dir / "centres" / f"{code}.json", kf)
        centre_keys[code] = kf
    audit.record(db, "CENTRES_REGISTERED", actor=admin, details={"count": n_centres, "offline": sum(1 for i in range(n_centres) if (i + 1) % offline_every == 0)})

    bank = build_bank()
    for item in bank:
        s = setters[item["setter"]]
        q = Question(topic_id=topics[item["topic"]].id, setter_id=s.id, status="APPROVED")
        set_difficulty(q, item["b"])
        mark_synthetic(q)
        db.add(q)
        db.flush()
        add_version(db, q, item, s)
        q.approved_version = 1
        db.add(QuestionReview(question_id=q.id, version=1, reviewer_id=reviewers[q.id % 2].id, decision="APPROVE", comment="Calibrated against pilot data.", calibrated_b=item["b"]))
    audit.record(db, "QUESTION_BANK_IMPORTED", actor=admin, details={"questions": len(bank), "topics": 10, "setters": 40, "per_setter": 75})

    if extra_workflow:
        # reserve submissions (beyond the 3,000-item bank) to demonstrate the review workflow
        from .synthetic import GENERATORS

        for s_idx in range(5):
            s = setters[s_idx]
            for j in range(3 if s_idx else 6):
                t = (s_idx + j) % 10
                (stem, opts, ans), b = GENERATORS[t](rng)
                q = Question(topic_id=topics[t].id, setter_id=s.id, status="SUBMITTED" if j < 3 else ("DRAFT" if j < 5 else "REJECTED"))
                set_difficulty(q, b)
                mark_synthetic(q)
                db.add(q)
                db.flush()
                add_version(db, q, {"stem": "[Reserve] " + stem, "options": opts, "answer": ans, "explanation": "Reserve item."}, s)
                if q.status == "REJECTED":
                    db.add(QuestionReview(question_id=q.id, version=1, reviewer_id=reviewers[0].id, decision="REJECT", comment="Distractor (C) is ambiguous; please revise."))
    db.flush()
    return {"trustees": trustee_keys, "centres": centre_keys, "admin": admin}


def production_preflight(db: Session) -> None:
    """Refuse production startup when demo artefacts are present (attack 9)."""
    from .config import ConfigError
    from .security import verify_password

    problems = []
    known_demo = {"ghostpaper-demo", DEMO_PASSWORD}
    hashes = {h for (h,) in db.execute(select(User.password_hash).where(User.active.is_(True)).distinct())}
    for h in hashes:  # the seeder reuses one hash, so this is cheap
        if any(verify_password(pw, h) for pw in known_demo):
            problems.append("active accounts use the demonstration password")
            break
    demo_trustees = db.execute(select(Trustee).where(Trustee.status == "ACTIVE", Trustee.enrollment_method.in_(["DEMO_SIMULATED", "LEGACY_SERVER_GENERATED"]))).scalars().all()
    if demo_trustees:
        problems.append(f"{len(demo_trustees)} active trustee(s) have demo-simulated or server-generated keys; re-enrol them on their own devices")
    synthetic = db.execute(select(Question.id).where(Question.status == "APPROVED", Question.calibration_status == "SYNTHETIC").limit(1)).first()
    if synthetic:
        problems.append("the approved question bank contains SYNTHETIC items")
    if (get_settings().data_dir / "demo_keys").exists():
        problems.append("data/demo_keys exists on the API host")
    if problems:
        raise ConfigError("refusing production startup:\n  - " + "\n  - ".join(problems))


def write_credentials_note(path: Path):
    path.write_text(f"""# Ghost Paper - demonstration credentials (SYNTHETIC DATA ONLY)

All demo accounts use the password: `{DEMO_PASSWORD}`

| Role | Usernames |
|---|---|
| Administrator | admin |
| Question setter | setter01 ... setter40 |
| Reviewer | reviewer1, reviewer2 |
| Release trustee | trustee1 ... trustee5 (key files: demo_keys/trustees/trustee-N.json) |
| Examination centre | centre-c001 ... centre-c500 (device keys: demo_keys/centres/CNNN.json) |
| Investigator | investigator |
| Hall watchdog (C005, C010) | dedicated watchdog keys: demo_keys/watchdog/CNNN-watchdog.json (not the centre key) |

Offline centres: every 5th centre (C005, C010, ... C500) = 100 centres.

Private key files exist here only because this is a demonstration: the seeder
simulates the trustees' and centres' devices. Trustees were enrolled through the
real invitation + proof-of-possession ceremony; in production each trustee /
centre generates keys on its own device and the server never sees them.
""")
