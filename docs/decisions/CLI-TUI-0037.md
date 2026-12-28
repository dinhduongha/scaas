<a id="CLI-TUI-0037"></a>
### CLI-TUI-0037 — A request that follows a read opens on the client's clock, never at the read's return
- old: — · status: current · owner: no · date: 2026-12-28 · normative: decisions/CLI-TUI-0037.md#CLI-TUI-0037 · superseded-by: —

**Rule.** For an end-user client (`scaas-tui`, scaas-app), on the views of the two anonymity pools and of the
taxed confidential payment. (1) **The reads:** every read of those views that asks a node and that the user can
repeat or continue: a pool's scan, replay and view scan, the import of an opening, a page of a sent list, a page
of a received list, the read of what is owed and of its next step, the PQZ pool's availability. The rule holds
for each alike, whether or not it opened a ciphertext, so that no screen has to argue which read tells something.
(2) **The step:** one constant time of the build, the same for every read, user and chain, not a setting and
taken from nothing that was read. (3) **When the next request may start:** the controls of that view whose act
asks a node (the next page, the same read again, another of those reads, an operation's preparation) become live
one step after the read's request, counted on the device's monotonic clock; where the read returned later than
that, at the next whole multiple of the step counted from the same request. Never at the return, and never a time
counted from it. (4) **What is not held back:** the read's answer is drawn when it returns; a control that asks
no node (a row opened, a filter, the kept notes) is live at once; cancel is live at once. (5) A request the user
starts is sent when the control is used; the client queues none to send at the boundary by itself.
**Status.** SPECIFIED, nothing built.
**Why.** The SDK's sent lists say it of themselves: start the next call on a clock of your own, not when this one
returns, because that moment tells a node how long the amounts took to find. A control that is live at the return
gives the node the return plus a person's reaction time, which bounds the same duration. The amounts of a received
list are chosen by its payers, so the duration there is an answer to a question another party asked
([ARCH-POS-0013](ARCH-POS-0013.md): timing). A scan's duration follows the notes it found.
**Cost if wrong.** A node, or a payer who watches one, reads from the times of two requests how long a device
searched for amounts, and so something of the amounts; a user who waits up to one step before the next page is the
price.
**Source.** Controller call 2026-12-28 (owner: no, the owner may override), after review row F-1 of the L7 texts;
[the taxed payment's clients](../superpowers/specs/2026-12-28-taxed-payment-clients.md) §5;
the pools' client specs, §23.14 and §28.14.
