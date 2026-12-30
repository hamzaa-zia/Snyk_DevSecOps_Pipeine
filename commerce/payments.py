import uuid


def simulate_payment(_amount_cents):
    return {"status": "approved", "reference": f"sim-{uuid.uuid4().hex}"}
