"""Cyber-physical examination security: RF Sentinel, RFID custody, smart transit locks,
device middleware, Red Team / Blue Team laboratory.

Layering (no microservices - modules in the existing FastAPI process plus optional edge agents):
    adapters (physical | simulated)  ->  signed normalised events  ->  middleware (verify, store)
    ->  rules (alerts)  ->  correlation (incidents, unified timeline)  ->  API / dashboard.
"""
