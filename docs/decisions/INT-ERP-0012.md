### INT-ERP-0012 — ERP mirrors markets and books DEX fees
- old: R35(erp) · status: current · owner: yes · date: 2026-10-08 · normative: integration.md#INT-ERP-0012 · superseded-by: —

Change: no separate relayer fee; bookings from `LegSettled` (received, `dexFee`, relayer and treasury shares). Source add: §3 MG-8.3.
Change (2026-10-08): on the exchange path the record is `ExchangeLegSettled`; the company books `receivedFloor − dexFee + surplus` and shows the surplus as price improvement. Source add: `history/specs/2026-10-08-dex-exchange-design.md` §3 DS-8.
