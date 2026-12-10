"""Demonstration-environment seeder (synthetic data only).

Creates exactly the fixed configuration from the problem statement:
  500 centres (100 = 20% offline), 10 topics, 40 setters x 75 = 3,000
  approved questions, 5 trustees, plus admin / reviewers / investigator.
Trustee and centre private keys are written to data/demo_keys/ - in a real
deployment they are generated on the trustee's / centre's own device and
never exist on the server.
"""
from __future__ import annotations

import json
import os
import random
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from . import audit
from .clients import new_keyfile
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


def seed_base(db: Session, n_centres: int = 500, offline_every: int = 5, keys_dir: Path | None = None, extra_workflow: bool = True) -> dict:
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

    trustee_keys = {}
    for slot in range(1, 6):
        u = user(f"trustee{slot}", TRUSTEE_NAMES[slot - 1], "TRUSTEE")
        kf = new_keyfile("trustee", f"trustee{slot}")
        kf["slot"] = slot
        db.add(Trustee(user_id=u.id, slot=slot, ed25519_pk=kf["ed25519_pk"], x25519_pk=kf["x25519_pk"]))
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
                db.add(q)
                db.flush()
                add_version(db, q, {"stem": "[Reserve] " + stem, "options": opts, "answer": ans, "explanation": "Reserve item."}, s)
                if q.status == "REJECTED":
                    db.add(QuestionReview(question_id=q.id, version=1, reviewer_id=reviewers[0].id, decision="REJECT", comment="Distractor (C) is ambiguous; please revise."))
    db.flush()
    return {"trustees": trustee_keys, "centres": centre_keys, "admin": admin}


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

Offline centres: every 5th centre (C005, C010, ... C500) = 100 centres.

Private key files exist here only because this is a demonstration. In production
each trustee / centre generates keys on its own device.
""")
