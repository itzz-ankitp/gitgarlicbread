# Open5GS / private-5G telemetry transport

The dspR-A100 is used here as a **receiver**. It is not a 5G modem or gNB, and nothing in this
project claims it is. Private 5G is only one of the paths telemetry can take. Application-level
Ed25519 event signatures, plus mTLS where configured, stay in force over 5G exactly as over a LAN.

## What exists

| Piece | Status |
|---|---|
| `SimulatedLinkTransport(name="SIM_5G_UE")` | **Working, simulated.** Models detach / radio link failure (no PDU session), loss and latency. Used by lab scenarios RT-08 and RT-09. |
| `HttpTransport(local_address=<UE IP>)` | **Working code, not run against Open5GS here.** Binds the HTTPS socket to the UE tunnel address, so traffic leaves via `uesimtun0` → UPF → N6. |
| `scripts/edge_agent.py --transport https --bind <UE IP>` | Edge agent on the UERANSIM host. |
| Edge buffering and resynchronisation | **Working, tested.** Events are signed before buffering. Outages produce a signed `EDGE_LINK` report. The server flags late events `DELAYED`, and `DEVICE_SILENT` fires during an outage. |

## Path with your Dockerized Open5GS

1. Bring up Open5GS and UERANSIM (gNB and UE) with a subscriber provisioned in the WebUI. In the UE
   container, `ip addr show uesimtun0` gives the UE IP, for example `10.45.0.2`.
2. Make the Ghost Paper API reachable from the UPF's N6 network. Route or NAT the Open5GS
   `ogstun` subnet to the API host. Prefer the TLS port with client certificates
   (see `docs/CPS_DEPLOYMENT.md`).
3. On the UE host:
   ```bash
   GP_ADMIN_PASSWORD=... python scripts/edge_agent.py --api https://gp.lab:8443 --transport https \
       --bind 10.45.0.2 --ca ca.pem --cert edge.crt --key edge.key
   ```
   Enrolment is a one-time admin action and may use any path. Telemetry then flows over the UE.
4. Test connectivity loss by stopping the UE, or the gNB, for a few minutes:
   * The agent buffers events.
   * The server raises `DEVICE_SILENT` after `GP_CPS_SILENT_AFTER_S`.
   * On reattach, the buffered events arrive flagged `DELAYED` and a `CONNECTIVITY_LOSS` alert
     records the outage.
   * Check the result on **Devices & network** and in the timeline.

## Not claimed

* No 5G-specific security property is relied on. The UE's SIM authentication protects network
  access, not event authenticity.
* Delivery latency over a real UPF has not been measured in this build.
