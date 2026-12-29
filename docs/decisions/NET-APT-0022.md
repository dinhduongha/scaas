### NET-APT-0022 — Lazy open requires application line
- old: RS11-22 · status: current · owner: no · date: 2026-10-07 · normative: networks/aptos.md#NET-APT-0022 · superseded-by: —

**Why.** Opt-in was not enough — every client-opened Account starts without origins (`meta.move:345`; `check_envelope` requires `application` only when origins exist, `auth.move:132, 138`), and a phishing page that obtained a `signMessage` can submit `relay_pay` itself (relayer `0x0`) without passing the client.
**Source.** [history/specs/2026-10-04-net-aptos.md](../history/specs/2026-10-04-net-aptos.md) line 698.
